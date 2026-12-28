// Package flqueue reads FL jobs from their RabbitMQ queue. The orchestrator's
// RabbitMQ user may only read: the queue is checked (passive declare), never
// declared, bound or given a policy.
package flqueue

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
)

const (
	firstBackoff = time.Second
	maxBackoff   = 30 * time.Second
	// stableAfter is how long a connection must have lasted for the next
	// retry to start quickly again.
	stableAfter = time.Minute
)

// Consumer takes one message at a time off Queue.
type Consumer struct {
	URL   string // holds the password: never logged
	Queue string
	// Accept saves the job. The message is acknowledged once it returns nil,
	// dead-lettered for fljob.ErrUnreadable, and put back for any other error.
	Accept func(body []byte, messageID string) error
	// RetryPause is the wait before putting a message back (default 5s).
	RetryPause time.Duration
}

// CheckURL says whether rawURL is a usable AMQP address, without repeating it.
func CheckURL(rawURL string) error {
	if _, err := amqp.ParseURI(rawURL); err != nil {
		return errors.New("FL_RMQ_URL is not a valid amqp:// or amqps:// address") // err would repeat the URL
	}
	return nil
}

// Run consumes until ctx is cancelled, reconnecting for ever.
func (c *Consumer) Run(ctx context.Context) {
	if err := CheckURL(c.URL); err != nil {
		log.Printf("[fl-queue] %v", err)
		return
	}
	backoff := firstBackoff
	for ctx.Err() == nil {
		started := time.Now()
		err := c.consume(ctx)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) > stableAfter {
			backoff = firstBackoff
		}
		log.Printf("[fl-queue] queue %q not available: %s; trying again in %s", c.Queue, c.scrub(err), backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, maxBackoff)
	}
}

// scrub is err's text without the password, should a library ever quote it.
func (c *Consumer) scrub(err error) string {
	if err == nil {
		return "the connection was closed"
	}
	msg := err.Error()
	if u, perr := amqp.ParseURI(c.URL); perr == nil && u.Password != "" && u.Password != "guest" {
		msg = strings.ReplaceAll(msg, u.Password, "***")
	}
	return msg
}

func (c *Consumer) consume(ctx context.Context) error {
	conn, err := amqp.DialConfig(c.URL, amqp.Config{Heartbeat: 10 * time.Second, Dial: amqp.DefaultDial(10 * time.Second)})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ch, err := conn.Channel()
	if err != nil {
		return err
	}
	if _, err := ch.QueueDeclarePassive(c.Queue, true, false, false, false, nil); err != nil {
		return err
	}
	if err := ch.Qos(1, 0, false); err != nil {
		return err
	}
	closed := ch.NotifyClose(make(chan *amqp.Error, 1))
	messages, err := ch.Consume(c.Queue, "", false, false, false, false, nil)
	if err != nil {
		return err
	}
	log.Printf("[fl-queue] waiting for jobs on queue %q", c.Queue)
	for {
		select {
		case <-ctx.Done():
			return nil
		case d, ok := <-messages:
			if !ok {
				select {
				case e := <-closed:
					if e != nil {
						return e
					}
				default:
				}
				return nil
			}
			c.Handle(ctx, d)
		}
	}
}

// Handle accepts one delivery and settles it.
func (c *Consumer) Handle(ctx context.Context, d amqp.Delivery) {
	err := c.Accept(d.Body, d.MessageId)
	var settle error
	switch {
	case err == nil:
		settle = d.Ack(false)
	case errors.Is(err, fljob.ErrUnreadable):
		log.Printf("[fl-queue] message %q rejected: %v", d.MessageId, err)
		settle = d.Reject(false)
	default:
		log.Printf("[fl-queue] message %q not saved, putting it back: %v", d.MessageId, err)
		pause := c.RetryPause
		if pause <= 0 {
			pause = 5 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
		settle = d.Nack(false, true)
	}
	if settle != nil {
		// The broker delivers it again; a saved job is then only acknowledged.
		log.Printf("[fl-queue] message %q: could not tell the queue: %s", d.MessageId, c.scrub(settle))
	}
}
