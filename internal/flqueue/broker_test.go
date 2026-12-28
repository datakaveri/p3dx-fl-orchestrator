package flqueue

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
)

// Against a real broker, skipped without one:
//
//	FL_TEST_RMQ_ADMIN_URL  may declare, delete and publish
//	FL_TEST_RMQ_URL        the orchestrator's user: read on ^fl-request, nothing else
func TestAgainstARealBroker(t *testing.T) {
	adminURL, readerURL := os.Getenv("FL_TEST_RMQ_ADMIN_URL"), os.Getenv("FL_TEST_RMQ_URL")
	if adminURL == "" || readerURL == "" {
		t.Skip("FL_TEST_RMQ_ADMIN_URL and FL_TEST_RMQ_URL not set")
	}
	conn, err := amqp.Dial(adminURL)
	if err != nil {
		t.Fatal("admin cannot connect")
	}
	defer conn.Close()
	ch, err := conn.Channel()
	if err != nil {
		t.Fatal(err)
	}
	queue := fmt.Sprintf("fl-request-test-%d", time.Now().UnixNano())
	dead := queue + ".dlq"
	declare := func() {
		if _, err := ch.QueueDeclare(dead, true, false, false, false, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := ch.QueueDeclare(queue, true, false, false, false,
			amqp.Table{"x-dead-letter-exchange": "", "x-dead-letter-routing-key": dead}); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(body string) {
		if err := ch.PublishWithContext(context.Background(), "", queue, false, false,
			amqp.Publishing{MessageId: body, Body: []byte(body)}); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		_, _ = ch.QueueDelete(queue, false, false, false)
		_, _ = ch.QueueDelete(dead, false, false, false)
	}()

	var mu sync.Mutex
	got := map[string]int{}
	seen := func(body string) int {
		mu.Lock()
		defer mu.Unlock()
		return got[body]
	}
	consumer := &Consumer{URL: readerURL, Queue: queue, RetryPause: 50 * time.Millisecond,
		Accept: func(body []byte, id string) error {
			mu.Lock()
			defer mu.Unlock()
			got[string(body)]++
			switch {
			case string(body) != id:
				return fmt.Errorf("message id %q", id)
			case id == "bad":
				return fljob.ErrUnreadable
			case id == "again" && got[id] == 1:
				return fmt.Errorf("disk full")
			}
			return nil
		}}
	wait := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s (got %v)", what, got)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { consumer.Run(ctx); close(done) }() // the queue is not there yet
	time.Sleep(500 * time.Millisecond)
	declare()
	publish("good")
	publish("bad")
	publish("again")
	wait("the three messages", func() bool { return seen("good") == 1 && seen("bad") == 1 && seen("again") == 2 })
	wait("the dead letter", func() bool {
		d, ok, err := ch.Get(dead, true)
		return err == nil && ok && string(d.Body) == "bad"
	})

	// The queue goes away and comes back: the consumer finds it again.
	if _, err := ch.QueueDelete(queue, false, false, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	declare()
	publish("after")
	wait("consuming after the queue came back", func() bool { return seen("after") == 1 })

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
	// Everything was settled: nothing comes back once the consumer is gone.
	time.Sleep(300 * time.Millisecond)
	state, err := ch.QueueDeclarePassive(queue, true, false, false, false, nil)
	if err != nil || state.Messages != 0 || state.Consumers != 0 {
		t.Fatalf("queue after stopping: %+v, %v", state, err)
	}
}
