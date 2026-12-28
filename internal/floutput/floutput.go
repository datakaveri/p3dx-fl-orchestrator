// Package floutput keeps finished FL sessions' results (the final model, its
// metrics and a layer summary) on disk and reads them back. The reading side
// and its JSON shape are moved from gov_layer (GET /fl-output/{id}).
//
// One directory per job:
//
//	model_<sid>_round_<N>.<ext>   the final global model
//	metrics.json                  flo_server's metrics; written last, so its presence means "complete"
//	model_summary.json            inspect_model.py's output, when it worked
package floutput

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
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

const (
	metricsFile = "metrics.json"
	summaryFile = "model_summary.json"
)

// Source is a finished session's result, still on its server VM.
type Source struct {
	Metrics []byte // JSON object
	Round   int
	File    string // the model's file name
	Size    int64
	Stream  func(w io.Writer) error             // copies the model
	Inspect func(script []byte) ([]byte, error) // runs script against the model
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

// Save stores src in dir: each file through a temp file and a rename. The
// model summary is best effort; its error is returned apart.
func Save(dir string, src *Source) (summaryErr, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if src.File != filepath.Base(src.File) || strings.HasPrefix(src.File, ".") {
		return nil, fmt.Errorf("unexpected model file name %q", src.File)
	}
	var metrics map[string]any
	if err := json.Unmarshal(src.Metrics, &metrics); err != nil || metrics == nil {
		return nil, errors.New("metrics are not a JSON object")
	}
	err = writeAtomic(dir, src.File, func(w io.Writer) error {
		c := &counter{w: w}
		if err := src.Stream(c); err != nil {
			return fmt.Errorf("read model: %w", err)
		}
		if c.n != src.Size {
			return fmt.Errorf("read model: got %d bytes, expected %d", c.n, src.Size)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if src.Inspect != nil {
		summaryErr = saveSummary(dir, src)
	}
	metrics["fetched_at"] = time.Now().UTC().Format(time.RFC3339)
	out, err := json.Marshal(metrics)
	if err != nil {
		return summaryErr, err
	}
	return summaryErr, writeAtomic(dir, metricsFile, func(w io.Writer) error {
		_, err := w.Write(out)
		return err
	})
}

func saveSummary(dir string, src *Source) error {
	out, err := src.Inspect(InspectScript)
	if err != nil {
		return err
	}
	if !json.Valid(out) {
		return errors.New("the model inspector returned invalid JSON")
	}
	return writeAtomic(dir, summaryFile, func(w io.Writer) error {
		_, err := w.Write(out)
		return err
	})
}

type counter struct {
	w io.Writer
	n int64
}

func (c *counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func writeAtomic(dir, name string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(dir, "."+name+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = write(tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, name))
}

var modelRe = regexp.MustCompile(`^model_(.+)_round_(\d+)\.[A-Za-z0-9]+$`)

// Model returns the stored model of session sid in dir, or nil.
func Model(dir, sid string) (*Artifact, int, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	var best *Artifact
	bestRound := -1
	for _, e := range entries {
		m := modelRe.FindStringSubmatch(e.Name())
		if e.IsDir() || m == nil || m[1] != sid {
			continue
		}
		round, _ := strconv.Atoi(m[2])
		info, err := e.Info()
		if err != nil || round <= bestRound {
			continue
		}
		bestRound = round
		best = &Artifact{File: e.Name(), SizeBytes: info.Size(), ModifiedAt: info.ModTime().UTC().Format(time.RFC3339)}
	}
	if best == nil {
		return nil, 0, nil
	}
	return best, bestRound, nil
}

// Load reads what Save stored for session sid; a dir without it is a
// "not_found" view.
func Load(dir, sid string) (*View, error) {
	v := &View{Status: "not_found", SessionID: sid, PerRound: []Round{}}
	model, modelRound, err := Model(dir, sid)
	if err != nil {
		return nil, err
	}
	var metrics map[string]any
	if b, err := os.ReadFile(filepath.Join(dir, metricsFile)); err == nil {
		if err := json.Unmarshal(b, &metrics); err != nil {
			metrics = nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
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
	v.Rounds.Done = len(v.PerRound)
	if model != nil {
		v.Rounds.Done = max(v.Rounds.Done, modelRound)
		v.Artifact = model
	}
	if metrics != nil && model != nil {
		v.Status = "ready"
	}
	if b, err := os.ReadFile(filepath.Join(dir, summaryFile)); err == nil && json.Valid(b) {
		v.ModelSummary = b
	}
	return v, nil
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
