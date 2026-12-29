// Package infraclient is the orchestrator's client for p3dx-infra-manager
// (docs/API.md of that service): the only thing that creates or deletes VMs
// and the only holder of any Azure credential. Calls carry X-Internal-Key.
package infraclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Error codes callers branch on.
const (
	CodeTokenNeeded = "AZURE_TOKEN_NEEDED" // destroy: provider token missing, expiring or rejected
	CodeDryRun      = "DRY_RUN"            // destroy: the infra manager is in dry-run mode
	CodeNotFound    = "DEPLOYMENT_NOT_FOUND"
	CodeJobNotFound = "JOB_NOT_FOUND"
	CodeBusy        = "DEPLOYMENT_BUSY" // destroy: the VM is still being created
)

// Error is an error the infra manager reported, either as an HTTP error body
// or as a failed job's error. Message is the human text (for job errors it
// carries its own "CODE: " prefix, as the UI has always shown it).
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Code
}

// Is matches by code, so errors.Is(err, ErrTokenNeeded) works on any Error.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// Sentinels for errors.Is.
var (
	ErrTokenNeeded = &Error{Code: CodeTokenNeeded}
	ErrDryRun      = &Error{Code: CodeDryRun}
	ErrNotFound    = &Error{Code: CodeNotFound}
	ErrJobNotFound = &Error{Code: CodeJobNotFound}
	ErrBusy        = &Error{Code: CodeBusy}
)

// Event is one progress line of a job (seq starts at 1).
type Event struct {
	Seq     int    `json:"seq"`
	Step    string `json:"step"`
	Command string `json:"command"`
	Status  string `json:"status"`
	Message string `json:"message"`
	At      string `json:"at"`
}

// Job states.
const (
	JobRunning   = "running"
	JobSucceeded = "succeeded"
	JobFailed    = "failed"
)

// Outputs are an apply job's results.
type Outputs struct {
	PublicIP   string `json:"publicIp"`
	VMName     string `json:"vmName"`
	SSHCommand string `json:"sshCommand"`
}

// Job is a snapshot of an apply / destroy / plan-destroy job.
type Job struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	State   string   `json:"state"`
	Events  []Event  `json:"events"`
	Outputs Outputs  `json:"outputs"`
	Summary []string `json:"summary"` // destroy / plan-destroy: terraform's summary lines
	Error   *Error   `json:"error"`
}

// Err is the job's failure as an error, nil unless it failed.
func (j *Job) Err() error {
	if j.State != JobFailed {
		return nil
	}
	if j.Error == nil {
		return &Error{Code: "INTERNAL", Message: "the infrastructure job failed"}
	}
	return j.Error
}

// CreateRequest is POST /infra/v1/deployments. SSHPrivateKey is a secret.
type CreateRequest struct {
	Workload      string `json:"workload"`
	Group         string `json:"group"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	Owner         string `json:"owner"`
	InstanceKey   string `json:"instanceKey"`
	SSHPublicKey  string `json:"sshPublicKey"`
	SSHPrivateKey string `json:"sshPrivateKey"`
}

// Deployment is one VM under a name (GET /infra/v1/deployments).
type Deployment struct {
	StateKey      string `json:"stateKey"`
	Role          string `json:"role"`
	Owner         string `json:"owner"`
	Group         string `json:"group"`
	VMName        string `json:"vmName"`
	ResourceGroup string `json:"resourceGroup"`
}

// Health is GET /infra/v1/health.
type Health struct {
	OK     bool `json:"ok"`
	DryRun bool `json:"dryRun"`
}

// Client talks to one infra manager.
type Client struct {
	base string
	key  string
	http *http.Client
	// PollInterval is how often Wait asks for job progress (default 2s).
	PollInterval time.Duration
}

// New returns a client for the infra manager at baseURL.
func New(baseURL, internalKey string) *Client {
	return &Client{
		base:         strings.TrimRight(baseURL, "/") + "/infra/v1",
		key:          internalKey,
		http:         &http.Client{Timeout: 30 * time.Second},
		PollInterval: 2 * time.Second,
	}
}

// do sends one request and decodes a 2xx JSON body into out (if non-nil);
// any other status becomes an *Error carrying the body's error code.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Internal-Key", c.key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("infra manager: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		var e struct{ Error, Message string }
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = "HTTP_" + strconv.Itoa(resp.StatusCode)
		}
		return &Error{Code: e.Error, Message: e.Message}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("infra manager: malformed response: %w", err)
	}
	return nil
}

// jobStarted is the 202 reply of both create and destroy.
type jobStarted struct {
	InfraJobID     string `json:"jobId"`
	AlreadyRunning bool   `json:"alreadyRunning"`
}

// CreateDeployment starts a terraform apply and returns its job id. When a
// job for the same deployment is already running, that job's id is returned
// with alreadyRunning set (it was started with another caller's SSH key).
func (c *Client) CreateDeployment(ctx context.Context, req CreateRequest) (infraJobID string, alreadyRunning bool, err error) {
	var out jobStarted
	err = c.do(ctx, http.MethodPost, "/deployments", req, &out)
	return out.InfraJobID, out.AlreadyRunning, err
}

// Destroy starts a terraform destroy (or, with planOnly, `plan -destroy`)
// of one deployment and returns its job id. ErrNotFound: no such state.
func (c *Client) Destroy(ctx context.Context, workload, name, stateKey string, planOnly bool) (string, error) {
	var out jobStarted
	err := c.do(ctx, http.MethodPost, "/deployments/destroy", map[string]any{
		"workload": workload, "name": name, "stateKey": stateKey, "planOnly": planOnly,
	}, &out)
	return out.InfraJobID, err
}

// ListDeployments returns the real (non-dry-run) VMs under one name.
func (c *Client) ListDeployments(ctx context.Context, workload, name string) ([]Deployment, error) {
	var out struct {
		Deployments []Deployment `json:"deployments"`
	}
	q := url.Values{"workload": {workload}, "name": {name}}
	err := c.do(ctx, http.MethodGet, "/deployments?"+q.Encode(), nil, &out)
	return out.Deployments, err
}

// Job returns the job's state and the events with seq > after.
func (c *Client) Job(ctx context.Context, id string, after int) (*Job, error) {
	var out struct {
		Job Job `json:"job"`
	}
	if err := c.do(ctx, http.MethodGet, "/jobs/"+url.PathEscape(id)+"?after="+strconv.Itoa(after), nil, &out); err != nil {
		return nil, err
	}
	return &out.Job, nil
}

// Token describes a stored provider Azure token; the token itself is never
// returned.
type Token struct {
	Group     string    `json:"group"`
	Owner     string    `json:"owner"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Tokens lists the stored tokens of a workload, of one group and/or owner.
func (c *Client) Tokens(ctx context.Context, workload, group, owner string) ([]Token, error) {
	var out struct {
		Tokens []Token `json:"tokens"`
	}
	q := url.Values{"workload": {workload}}
	if group != "" {
		q.Set("group", group)
	}
	if owner != "" {
		q.Set("owner", owner)
	}
	err := c.do(ctx, http.MethodGet, "/tokens?"+q.Encode(), nil, &out)
	return out.Tokens, err
}

// Health reports whether the infra manager is up and in dry-run mode.
func (c *Client) Health(ctx context.Context) (*Health, error) {
	var out Health
	if err := c.do(ctx, http.MethodGet, "/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// maxPollFailures is how many polls in a row may fail (a blip, a restart)
// before Wait gives up on a job that may well still be running.
const maxPollFailures = 5

// Wait polls the job until it leaves "running", handing each new event to
// onEvent (may be nil). The returned job is the final snapshot; the error is
// the job's own failure (see Job.Err) or a polling failure.
func (c *Client) Wait(ctx context.Context, infraJobID string, onEvent func(Event)) (*Job, error) {
	after, failures := 0, 0
	for {
		job, err := c.Job(ctx, infraJobID, after)
		switch {
		case err == nil:
			failures = 0
			for _, ev := range job.Events {
				if onEvent != nil {
					onEvent(ev)
				}
				after = ev.Seq
			}
			if job.State != JobRunning {
				return job, job.Err()
			}
		case ctx.Err() != nil || errors.Is(err, ErrJobNotFound):
			return nil, err
		default:
			if failures++; failures >= maxPollFailures {
				return nil, err
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.PollInterval):
		}
	}
}
