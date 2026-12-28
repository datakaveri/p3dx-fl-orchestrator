// Package govjob reports how a queued job is going to the refined gov_layer:
// PUT {GOV_LAYER_URL}/jobs/{jobId}/status with the orchestrator's service
// token.
package govjob

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Statuses a report carries.
const (
	Running   = "running"
	Completed = "completed"
	Failed    = "failed"
	Cancelled = "cancelled"
)

// What gov_layer can say about a job.
var (
	ErrNotFound = errors.New("gov_layer has no such job")
	ErrEnded    = errors.New("gov_layer says the job has already ended")
	ErrStop     = errors.New("gov_layer says to stop the job")
)

// Report is the body of one status report.
type Report struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
	Output  any    `json:"output,omitempty"`
}

// Client reports to one gov_layer.
type Client struct {
	base  string
	token func() (string, error)
	http  *http.Client
}

// New returns a client for gov_layer at base (with /api/v1), authenticating
// with token (the orchestrator's Keycloak service account).
func New(base string, token func() (string, error)) *Client {
	return &Client{base: strings.TrimRight(base, "/"), token: token, http: &http.Client{Timeout: 30 * time.Second}}
}

// Send reports once. stop asks the orchestrator to stop the job.
func (c *Client) Send(ctx context.Context, jobID string, r Report) (stop bool, err error) {
	tok, err := c.token()
	if err != nil {
		return false, err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		c.base+"/jobs/"+url.PathEscape(jobID)+"/status", bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return false, fmt.Errorf("gov_layer report: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out struct {
		Stop  bool   `json:"stop"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &out)
	switch {
	case resp.StatusCode == http.StatusOK:
		return out.Stop, nil
	// Only gov_layer's own codes count: a proxy's bare 404 is an outage.
	case resp.StatusCode == http.StatusNotFound && out.Error == "JOB_NOT_FOUND":
		return false, ErrNotFound
	case resp.StatusCode == http.StatusConflict && out.Error == "JOB_ENDED":
		return false, ErrEnded
	}
	return false, fmt.Errorf("gov_layer report returned %d %s", resp.StatusCode, out.Error)
}

// Answered reports whether err means gov_layer has dealt with a report, so
// sending it again is pointless.
func Answered(err error) bool {
	return err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrEnded)
}

// Reporter sends one running job's progress: each change once, the current
// state again as a heartbeat, one report at a time and in order.
type Reporter struct {
	client                *Client
	jobID                 string
	every, retry, timeout time.Duration
	onStop                func(error) // ErrStop, ErrEnded or ErrNotFound; called once

	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}

	mu      sync.Mutex
	message string
}

// NewReporter starts reporting. message is what has been reported already (or,
// with sent false, what still has to be). every is the heartbeat, retry the
// wait after a failed report.
func NewReporter(client *Client, jobID, message string, sent bool, every, retry, timeout time.Duration, onStop func(error)) *Reporter {
	ctx, cancel := context.WithCancel(context.Background())
	r := &Reporter{
		client: client, jobID: jobID, every: every, retry: min(retry, every), timeout: timeout, onStop: onStop,
		cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{}),
		message: message,
	}
	first := every
	if !sent {
		first = 0
	}
	go r.loop(ctx, first)
	return r
}

// Progress reports message, unless it is what was reported last.
func (r *Reporter) Progress(message string) {
	r.mu.Lock()
	changed := message != r.message
	r.message = message
	r.mu.Unlock()
	if changed {
		select {
		case r.wake <- struct{}{}:
		default:
		}
	}
}

// Close ends progress reporting. When it returns no progress report is in
// flight or will be sent, so a final report cannot be overtaken by one.
func (r *Reporter) Close() {
	r.cancel()
	<-r.done
}

func (r *Reporter) loop(ctx context.Context, first time.Duration) {
	defer close(r.done)
	timer := time.NewTimer(first)
	defer timer.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-r.wake:
			if failing {
				continue // the retry carries the newest message
			}
		}
		if ctx.Err() != nil {
			return
		}
		r.mu.Lock()
		message := r.message
		r.mu.Unlock()

		// Not cancelled by Close: an aborted request might still arrive,
		// after the final report.
		send, cancel := context.WithTimeout(context.Background(), r.timeout)
		stop, err := r.client.Send(send, r.jobID, Report{Status: Running, Message: message})
		cancel()
		switch {
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrEnded):
			r.onStop(err)
			return
		case err == nil && stop:
			r.onStop(ErrStop)
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		if failing = err != nil; failing {
			log.Printf("[fl-jobs] %s: progress not reported, will try again: %v", r.jobID, err)
			timer.Reset(r.retry)
		} else {
			timer.Reset(r.every)
		}
	}
}
