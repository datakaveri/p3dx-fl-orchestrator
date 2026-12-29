// Package floutput keeps finished FL sessions' results (the final model, its
// metrics and a layer summary) in the database and reads them back. The reading side
// and its JSON shape are moved from gov_layer (GET /fl-output/{id}).
package floutput

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// InspectScript reads a .pt checkpoint without torch and prints a JSON summary.
// It runs on the server VM: python3 - <model path>.
//
//go:embed inspect_model.py
var InspectScript []byte

// MaxModelBytes is the largest model that can be saved.
const MaxModelBytes = 256 << 20

// Result is one job's saved result. It is saved whole, so that one there is
// complete.
type Result struct {
	JobID     string
	ModelFile string
	Model     []byte // left out when only the result is viewed
	Size      int64
	Round     int
	Metrics   []byte // JSON object
	Summary   []byte // JSON, nil when there is none
	FetchedAt time.Time
}

// ErrNotStored: the result was read, but the database did not take it.
var ErrNotStored = errors.New("the database did not take the result")

// Database is where the results are kept.
type Database interface {
	SaveResult(ctx context.Context, r Result) error
	// LoadResult returns the job's result, nil if there is none. Without
	// withModel the model's bytes are not read.
	LoadResult(ctx context.Context, jobID string, withModel bool) (*Result, error)
}

// Source is a finished session's result, still on its server VM.
type Source struct {
	Metrics []byte // JSON object
	Round   int
	File    string // the model's file name
	Size    int64
	Stream  func(w io.Writer) error             // copies the model
	Inspect func(script []byte) ([]byte, error) // runs script against the model
	Cleanup func()                              // what Close does, may be nil
}

// Close removes what was made to reach the VM.
func (s *Source) Close() {
	if s.Cleanup != nil {
		s.Cleanup()
	}
}

// Round is one round's validation metrics.
type Round struct {
	Round    int      `json:"round"`
	Accuracy *float64 `json:"accuracy"`
	Loss     *float64 `json:"loss"`
}

// Artifact is the stored model file.
type Artifact struct {
	File       string `json:"file"`
	SizeBytes  int64  `json:"size_bytes"`
	ModifiedAt string `json:"modified_at"`
}

// View is what GET /fl-output/{jobId} answers.
type View struct {
	Status    string `json:"status"` // ready | not_found
	SessionID string `json:"session_id"`
	Rounds    struct {
		Done  int  `json:"done"`
		Total *int `json:"total"`
	} `json:"rounds"`
	Final struct {
		Accuracy *float64 `json:"accuracy"`
		Loss     *float64 `json:"loss"`
	} `json:"final"`
	PerRound     []Round         `json:"per_round"`
	Artifact     *Artifact       `json:"artifact"`
	FetchedAt    *string         `json:"fetched_at"`
	ModelSummary json.RawMessage `json:"model_summary"`
}

// Save stores src as the job's result and returns how it reads. The model
// summary is best effort; its error is returned apart.
func Save(ctx context.Context, db Database, jobID string, src *Source) (view *View, summaryErr, err error) {
	if src.File != filepath.Base(src.File) || strings.HasPrefix(src.File, ".") {
		return nil, nil, fmt.Errorf("unexpected model file name %q", src.File)
	}
	var metrics map[string]any
	if err := json.Unmarshal(src.Metrics, &metrics); err != nil || metrics == nil {
		return nil, nil, errors.New("metrics are not a JSON object")
	}
	if src.Size > MaxModelBytes {
		return nil, nil, fmt.Errorf("the model is %d bytes, over the limit of %d MB", src.Size, MaxModelBytes>>20)
	}
	model := bytes.NewBuffer(make([]byte, 0, max(src.Size, 0)))
	c := &counter{w: model}
	if err := src.Stream(c); err != nil {
		return nil, nil, fmt.Errorf("read model: %w", err)
	}
	if c.n != src.Size {
		return nil, nil, fmt.Errorf("read model: got %d bytes, expected %d", c.n, src.Size)
	}
	r := Result{JobID: jobID, ModelFile: src.File, Model: model.Bytes(), Size: c.n, Round: src.Round,
		FetchedAt: time.Now().UTC()}
	if src.Inspect != nil {
		r.Summary, summaryErr = inspect(src)
	}
	metrics["fetched_at"] = r.FetchedAt.Format(time.RFC3339)
	if r.Metrics, err = json.Marshal(metrics); err != nil {
		return nil, summaryErr, err
	}
	if err := db.SaveResult(ctx, r); err != nil {
		return nil, summaryErr, fmt.Errorf("%w: %w", ErrNotStored, err)
	}
	return viewOf(jobID, &r), summaryErr, nil
}

func inspect(src *Source) ([]byte, error) {
	out, err := src.Inspect(InspectScript)
	if err != nil {
		return nil, err
	}
	if !json.Valid(out) {
		return nil, errors.New("the model inspector returned invalid JSON")
	}
	return out, nil
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > MaxModelBytes {
		return 0, fmt.Errorf("the model is over the limit of %d MB", MaxModelBytes>>20)
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// Load reads the result saved for job sid; a job without one is a "not_found"
// view.
func Load(ctx context.Context, db Database, sid string) (*View, error) {
	r, err := db.LoadResult(ctx, sid, false)
	if err != nil {
		return nil, err
	}
	return viewOf(sid, r), nil
}

// viewOf is what a result (nil: none) reads as.
func viewOf(sid string, r *Result) *View {
	v := &View{Status: "not_found", SessionID: sid, PerRound: []Round{}}
	if r == nil {
		return v
	}
	var metrics map[string]any
	if err := json.Unmarshal(r.Metrics, &metrics); err != nil {
		metrics = nil
	}
	if metrics != nil {
		v.PerRound = perRound(metrics)
		for _, r := range v.PerRound {
			if r.Accuracy != nil {
				v.Final.Accuracy = r.Accuracy
			}
			if r.Loss != nil {
				v.Final.Loss = r.Loss
			}
		}
		if n, ok := positiveInt(metrics["rounds_total"]); ok {
			v.Rounds.Total = &n
		} else if n, ok := findRounds(metrics["session_config"], 0); ok {
			v.Rounds.Total = &n
		}
		if at, ok := metrics["fetched_at"].(string); ok && at != "" {
			v.FetchedAt = &at
		}
	}
	v.Rounds.Done = max(len(v.PerRound), r.Round)
	v.Artifact = &Artifact{File: r.ModelFile, SizeBytes: r.Size, ModifiedAt: r.FetchedAt.UTC().Format(time.RFC3339)}
	if metrics != nil {
		v.Status = "ready"
	}
	if json.Valid(r.Summary) {
		v.ModelSummary = r.Summary
	}
	return v
}

// number reads a metric value leniently: a number, a numeric string, or a
// [round, value] pair (value taken).
func number(v any) *float64 {
	switch t := v.(type) {
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) {
			return nil
		}
		return &t
	case string:
		if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
			return number(f)
		}
	case []any:
		if len(t) == 2 {
			return number(t[1])
		}
	case map[string]any:
		for _, k := range []string{"value", "v"} {
			if x, ok := t[k]; ok {
				return number(x)
			}
		}
	}
	return nil
}

func series(v any) []*float64 {
	list, ok := v.([]any)
	if !ok {
		if n := number(v); n != nil {
			return []*float64{n}
		}
		return nil
	}
	out := make([]*float64, len(list))
	for i, x := range list {
		out[i] = number(x)
	}
	return out
}

// perRound normalises global_validation_metrics: the first key (sorted)
// containing "acc" is accuracy, the first containing "loss" is loss.
func perRound(metrics map[string]any) []Round {
	gvm, _ := metrics["global_validation_metrics"].(map[string]any)
	var acc, loss []*float64
	accSet, lossSet := false, false
	for _, k := range sortedKeys(gvm) {
		lk := strings.ToLower(k)
		if !accSet && strings.Contains(lk, "acc") {
			acc, accSet = series(gvm[k]), true
		} else if !lossSet && strings.Contains(lk, "loss") {
			loss, lossSet = series(gvm[k]), true
		}
	}
	out := make([]Round, max(len(acc), len(loss)))
	for i := range out {
		out[i].Round = i + 1
		if i < len(acc) {
			out[i].Accuracy = acc[i]
		}
		if i < len(loss) {
			out[i].Loss = loss[i]
		}
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func positiveInt(v any) (int, bool) {
	if f := number(v); f != nil && *f >= 1 && *f == math.Trunc(*f) {
		return int(*f), true
	}
	return 0, false
}

var roundKeys = []string{"num_training_rounds", "num_server_rounds", "num_rounds", "total_rounds", "rounds", "training_rounds", "server_rounds"}

// findRounds looks through session_config (up to a few levels deep) for a
// round-count key, in roundKeys priority order.
func findRounds(v any, depth int) (int, bool) {
	m, ok := v.(map[string]any)
	if !ok || depth > 3 {
		return 0, false
	}
	lower := make(map[string]any, len(m))
	for k, x := range m {
		lower[strings.ToLower(k)] = x
	}
	for _, k := range roundKeys {
		if n, ok := positiveInt(lower[k]); ok {
			return n, true
		}
	}
	for _, k := range sortedKeys(m) {
		if n, ok := findRounds(m[k], depth+1); ok {
			return n, true
		}
	}
	return 0, false
}
