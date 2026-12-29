package fljob

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
)

const (
	carol = "11111111-1111-1111-1111-111111111111"
	alice = "22222222-2222-2222-2222-222222222222"
	bob   = "33333333-3333-3333-3333-333333333333"
)

var now = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

// testdata/gov_message.json was written by the refined gov_layer's own code
// (contractgen.BuildContract and running.Message): alice with two datasets.
func govMessage(t *testing.T) []byte {
	b, err := os.ReadFile("testdata/gov_message.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseGovMessage(t *testing.T) {
	j, err := Parse(govMessage(t), "job-1760000000000-abc123def", now)
	if err != nil {
		t.Fatal(err)
	}
	if j.Problem != "" {
		t.Fatal(j.Problem)
	}
	if j.JobID != "job-1760000000000-abc123def" || j.ContractID == "" || !strings.HasPrefix(j.ContractHash, "sha256:") ||
		j.Purpose != "Find patterns" || j.ValidUntil.Year() != 2125 {
		t.Fatalf("job = %+v", j)
	}
	if j.Consumer != (Person{UserID: carol, Name: "carol"}) {
		t.Fatalf("consumer = %+v", j.Consumer)
	}
	// Listed once for each dataset: one provider each.
	if !reflect.DeepEqual(j.Providers, []Provider{{UserID: alice, Name: "alice"}, {UserID: bob, Name: "bob"}}) {
		t.Fatalf("providers = %+v", j.Providers)
	}
	if j.Settings != (flauto.FLRunConfig{NumRounds: 10, LocalEpochs: 2, LearningRate: 0.001, BatchSize: 32}) {
		t.Fatalf("settings = %+v", j.Settings)
	}
}

// change decodes the gov message, lets f alter its contract, and parses it.
func change(t *testing.T, f func(contract, parties map[string]any)) *Job {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(govMessage(t), &m); err != nil {
		t.Fatal(err)
	}
	contract := m["contract"].(map[string]any)
	f(contract, contract["parties"].(map[string]any))
	b, _ := json.Marshal(m)
	j, err := Parse(b, "", now)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestParseAcceptsEitherShapeOfARole(t *testing.T) {
	j := change(t, func(_, parties map[string]any) {
		parties["consumer"] = []any{parties["consumer"]}
		parties["provider"] = parties["provider"].([]any)[2]             // bob alone, as one object
		parties["infra_provider"] = parties["infra_provider"].([]any)[1] // and his machine
	})
	if j.Problem != "" || j.Consumer.Name != "carol" || len(j.Providers) != 1 || j.Providers[0].Name != "bob" {
		t.Fatalf("%+v", j)
	}
}

func TestParseImpossibleContracts(t *testing.T) {
	setting := func(key string, value any) func(_, parties map[string]any) {
		return func(_, parties map[string]any) {
			parties["consumer"].(map[string]any)["config"].(map[string]any)[key] = value
		}
	}
	machine := func(parties map[string]any, i int) map[string]any {
		return parties["infra_provider"].([]any)[i].(map[string]any)
	}
	for name, c := range map[string]struct {
		change func(contract, parties map[string]any)
		want   string
	}{
		"not FL":          {func(c, _ map[string]any) { c["technique"] = "SMPC" }, "not for federated learning"},
		"ended":           {func(c, _ map[string]any) { c["validity"] = map[string]any{"validUntil": "2026-01-01T00:00:00Z"} }, "has ended"},
		"no end date":     {func(c, _ map[string]any) { delete(c, "validity") }, "has ended"},
		"too many rounds": {setting("numRounds", 101), "settings are not valid"},
		"half a round":    {setting("numRounds", 1.5), "settings are not valid"},
		"text setting":    {setting("batchSize", "32"), "settings are not valid"},
		"no rate":         {setting("learningRate", 0), "settings are not valid"},
		"epochs":          {setting("localEpochs", 6), "settings are not valid"},
		"no providers":    {func(_, p map[string]any) { p["provider"] = []any{}; p["infra_provider"] = []any{} }, "no data provider"},
		"no consumer":     {func(_, p map[string]any) { delete(p, "consumer") }, "who the consumer is"},
		"nameless": {func(_, p map[string]any) {
			p["provider"].([]any)[2].(map[string]any)["name"] = ""
		}, "without a name"},
		"machine by someone else": {func(_, p map[string]any) {
			machine(p, 1)["userId"], machine(p, 1)["name"] = "u-host", "host"
		}, "their own machine"},
		"machine for someone else": {func(_, p map[string]any) { machine(p, 0)["config"].(map[string]any)["forProvider"] = bob }, "their own machine"},
		"a provider without a machine": {func(_, p map[string]any) {
			p["infra_provider"] = p["infra_provider"].([]any)[:1]
		}, "for bob"},
		"names too alike": {func(_, p map[string]any) {
			for _, list := range []string{"provider", "infra_provider"} {
				for _, e := range p[list].([]any) {
					e := e.(map[string]any)
					if e["userId"] == alice {
						e["name"] = "Sam.Smith"
					} else {
						e["name"] = "sam_smith"
					}
				}
			}
		}, "too alike"},
	} {
		t.Run(name, func(t *testing.T) {
			if j := change(t, c.change); !strings.Contains(j.Problem, c.want) {
				t.Fatalf("problem = %q, want %q", j.Problem, c.want)
			}
		})
	}
}

func TestParseUnreadable(t *testing.T) {
	for name, c := range map[string]struct{ body, id string }{
		"junk":           {"{", ""},
		"no contract":    {`{"other":1}`, ""},
		"no job id":      {`{"contract":{"contractId":"c"}}`, ""},
		"odd job id":     {`{"jobId":"job-../x","contract":{"contractId":"c"}}`, ""},
		"dotted job id":  {`{"jobId":"job-1.2","contract":{"contractId":"c"}}`, ""},
		"no contract id": {`{"jobId":"job-1-a","contract":{}}`, ""},
		"other id":       {`{"jobId":"job-1-a","contract":{"contractId":"c"}}`, "job-1-b"},
		"bad date":       {`{"jobId":"job-1-a","contract":{"contractId":"c","validity":{"validUntil":"soon"}}}`, ""},
		"bad parties":    {`{"jobId":"job-1-a","contract":{"contractId":"c","parties":{"provider":5}}}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(c.body), c.id, now); !errors.Is(err, ErrUnreadable) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
