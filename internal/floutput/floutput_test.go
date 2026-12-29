package floutput_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/memdb"
)

var ctx = context.Background()

func source(model string) *Source {
	return &Source{
		Metrics: []byte(`{"global_validation_metrics":{"val_accuracy":[[1,0.2],[2,"0.9"]],"loss":{"1":0}},
			"session_config":{"a":{"num_rounds":5}},"rounds_total":null}`),
		Round: 7, File: "model_job-1-a_round_7.pt", Size: int64(len(model)),
		Stream: func(w io.Writer) error { _, err := io.WriteString(w, model); return err },
		Inspect: func(script []byte) ([]byte, error) {
			if !strings.Contains(string(script), "data.pkl") {
				return nil, errors.New("wrong script")
			}
			return []byte(`{"total_params":3}`), nil
		},
	}
}

func TestSaveAndLoad(t *testing.T) {
	db := memdb.New()
	v, err := Load(ctx, db, "job-1-a")
	if err != nil || v.Status != "not_found" || v.Artifact != nil || v.ModelSummary != nil {
		t.Fatalf("empty = %+v, %v", v, err)
	}
	b, _ := json.Marshal(v)
	if !strings.Contains(string(b), `"per_round":[]`) || !strings.Contains(string(b), `"artifact":null`) ||
		!strings.Contains(string(b), `"model_summary":null`) || !strings.Contains(string(b), `"total":null`) {
		t.Fatalf("empty JSON = %s", b)
	}
	saved, summaryErr, err := Save(ctx, db, "job-1-a", source("weights"))
	if err != nil || summaryErr != nil {
		t.Fatal(err, summaryErr)
	}
	v, err = Load(ctx, db, "job-1-a")
	if err != nil {
		t.Fatal(err)
	}
	if v.Status != "ready" || v.Rounds.Done != 7 || *v.Rounds.Total != 5 || len(v.PerRound) != 2 ||
		*v.PerRound[1].Accuracy != 0.9 || *v.Final.Accuracy != 0.9 || v.Artifact.SizeBytes != 7 || v.FetchedAt == nil ||
		string(v.ModelSummary) != `{"total_params":3}` {
		b, _ := json.Marshal(v)
		t.Fatalf("view = %s", b)
	}
	a, _ := json.Marshal(saved)
	if again, _ := json.Marshal(v); string(a) != string(again) {
		t.Fatalf("Save returned %s, Load %s", a, again)
	}
	if r, err := db.LoadResult(ctx, "job-1-a", true); err != nil || string(r.Model) != "weights" || r.ModelFile != "model_job-1-a_round_7.pt" {
		t.Fatalf("saved model: %+v %v", r, err)
	}
}

func TestSaveFailures(t *testing.T) {
	short := source("weights")
	short.Size = 100
	broken := source("weights")
	broken.Stream = func(io.Writer) error { return errors.New("connection lost") }
	outside := source("weights")
	outside.File = "../model_job-1-a_round_7.pt"
	noMetrics := source("weights")
	noMetrics.Metrics = []byte(`[]`)
	huge := source("weights")
	huge.Size = MaxModelBytes + 1
	for name, src := range map[string]*Source{"short": short, "broken": broken, "path": outside, "metrics": noMetrics, "too large": huge} {
		db := memdb.New()
		_, _, err := Save(ctx, db, "job-1-a", src)
		if err == nil {
			t.Errorf("%s: saved", name)
		}
		if name == "too large" && !strings.Contains(err.Error(), "over the limit of 256 MB") {
			t.Errorf("%s: %v", name, err)
		}
		if v, _ := Load(ctx, db, "job-1-a"); v.Status != "not_found" || v.Artifact != nil {
			t.Errorf("%s: %+v", name, v)
		}
	}
	// A database that is away is a failure.
	down := memdb.New()
	down.SetDown(true)
	if _, _, err := Save(ctx, down, "job-1-a", source("weights")); err == nil {
		t.Error("saved into nothing")
	}
	// No summary is no failure.
	db := memdb.New()
	noSummary := source("weights")
	noSummary.Inspect = func([]byte) ([]byte, error) { return []byte("Traceback"), nil }
	_, summaryErr, err := Save(ctx, db, "job-1-a", noSummary)
	if err != nil || summaryErr == nil {
		t.Fatal(err, summaryErr)
	}
	if v, _ := Load(ctx, db, "job-1-a"); v.Status != "ready" || v.ModelSummary != nil {
		t.Fatalf("%+v", v)
	}
}

// The ported script reads a torch.save-style zip without torch.
func TestInspectScript(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	path := filepath.Join(t.TempDir(), "m.pt")
	zipIt := exec.Command(python, "-I", "-c", `
import collections, pickle, sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as z:
    z.writestr("m/data.pkl", pickle.dumps(collections.OrderedDict(rounds=3)))
`, path)
	if out, err := zipIt.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	cmd := exec.Command(python, "-I", "-", path)
	cmd.Stdin = strings.NewReader(string(InspectScript))
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var summary struct {
		Format string `json:"format"`
		Layers []struct{ Name string }
	}
	if json.Unmarshal(out, &summary) != nil || summary.Format != "pytorch_state_dict" || summary.Layers[0].Name != "rounds" {
		t.Fatalf("summary = %s", out)
	}
}
