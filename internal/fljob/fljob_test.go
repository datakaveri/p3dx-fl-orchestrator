package fljob

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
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
	if j.Settings != (govclient.FLRunConfig{NumRounds: 10, LocalEpochs: 2, LearningRate: 0.001, BatchSize: 32}) {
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

func TestStoreSurvivesARestartAndAnswersForGov(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "jobs")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := Parse(govMessage(t), "", now)
	if err := s.Add(*j); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(*j); err == nil {
		t.Fatal("added twice")
	}
	other := *j
	other.JobID, other.ContractID = "job-1-z", "c-other"
	if err := s.Add(other); err != nil {
		t.Fatal(err)
	}
	// A copy handed out is not the stored job.
	got, _ := s.Get(j.JobID)
	got.Providers[0].Name = "mallory"
	if again, _ := s.Get(j.JobID); again.Providers[0].Name != "alice" {
		t.Fatal("Get hands out the stored job")
	}
	if _, err := s.Update(j.JobID, func(j *Job) { j.Started = true; j.Providers[0].CredentialHash = "h" }); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(dir, j.JobID+".json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("job file: %v %v", info, err)
	}

	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	all := s.All()
	if len(all) != 2 || all[0].JobID != j.JobID || all[1].Seq != 2 || !all[0].Started || all[0].Providers[0].CredentialHash != "h" {
		t.Fatalf("reloaded = %+v", all)
	}

	parties, err := s.ContractParties(ctx, j.JobID)
	if err != nil || parties.UserName != "carol" || !parties.IsDataProvider("bob") {
		t.Fatalf("parties = %+v, %v", parties, err)
	}
	if _, err := s.ContractParties(ctx, "job-0-x"); !errors.Is(err, govclient.ErrNoContract) {
		t.Fatalf("unknown job: %v", err)
	}
	c, err := s.ContractByProject(ctx, j.ContractID)
	if err != nil || c.ProjectID != j.ContractID || c.ContractID != j.ContractID || c.SessionID != j.JobID || c.FLConfig.NumRounds != 10 {
		t.Fatalf("contract = %+v, %v", c, err)
	}
	auth, err := s.GatewayAuthorization(ctx, j.JobID, now)
	if err != nil || auth.ProjectID != j.ContractID || auth.SubmissionID != j.JobID || len(auth.Parties) != 2 ||
		auth.Parties[0].ID != alice || auth.Parties[0].Name != "alice" || !auth.ValidUntil.Equal(j.ValidUntil) {
		t.Fatalf("authorization = %+v, %v", auth, err)
	}
	if _, err := s.GatewayAuthorization(ctx, j.JobID, j.ValidUntil); !errors.Is(err, govclient.ErrContractExpired) {
		t.Fatalf("ended contract: %v", err)
	}
	_, _ = s.Update(j.JobID, func(j *Job) { j.Result = ResultFailed })
	if _, err := s.GatewayAuthorization(ctx, j.JobID, now); err == nil {
		t.Fatal("authorized an ended job")
	}
	if _, err := s.ContractByProject(ctx, j.ContractID); err == nil {
		t.Fatal("contract of an ended job")
	}
	if _, ok := s.Active(j.ContractID); ok {
		t.Fatal("an ended job is not active")
	}
}
