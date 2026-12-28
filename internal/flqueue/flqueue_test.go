package flqueue

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
)

type acks struct{ got []string }

func (a *acks) Ack(uint64, bool) error { a.got = append(a.got, "ack"); return nil }
func (a *acks) Nack(_ uint64, _, requeue bool) error {
	a.got = append(a.got, fmt.Sprintf("nack %t", requeue))
	return nil
}
func (a *acks) Reject(_ uint64, requeue bool) error {
	a.got = append(a.got, fmt.Sprintf("reject %t", requeue))
	return nil
}

func TestHandleSettlesByOutcome(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, "ack"},
		{fmt.Errorf("%w: junk", fljob.ErrUnreadable), "reject false"}, // to the dead-letter queue
		{errors.New("disk full"), "nack true"},
	} {
		a := &acks{}
		var gotBody, gotID string
		consumer := &Consumer{RetryPause: 20 * time.Millisecond, Accept: func(body []byte, id string) error {
			gotBody, gotID = string(body), id
			if len(a.got) != 0 {
				t.Error("settled before the job was saved")
			}
			return c.err
		}}
		start := time.Now()
		consumer.Handle(context.Background(), amqp.Delivery{Acknowledger: a, Body: []byte("b"), MessageId: "job-1-a"})
		if len(a.got) != 1 || a.got[0] != c.want || gotBody != "b" || gotID != "job-1-a" {
			t.Errorf("%v: %v", c.err, a.got)
		}
		if c.want == "nack true" && time.Since(start) < 20*time.Millisecond {
			t.Error("put back without a pause")
		}
	}
}

func TestBadURLIsNeverRepeated(t *testing.T) {
	err := CheckURL("amqp://user:hunter2@host:notaport/")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
	if err := CheckURL("amqps://user:hunter2@host:5671/vhost"); err != nil {
		t.Fatal(err)
	}
	c := &Consumer{URL: "amqp://user:hunter2@host:5672/"}
	if got := c.scrub(errors.New("could not log in with hunter2")); strings.Contains(got, "hunter2") {
		t.Fatal(got)
	}
	done := make(chan struct{})
	go func() { (&Consumer{URL: "not a url"}).Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("kept trying an unusable address")
	}
}

func TestRunStopsWhileRetrying(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&Consumer{URL: "amqp://u:p@127.0.0.1:1/", Queue: "fl-request"}).Run(ctx) // nothing listens there
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
}
