package fljob_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/memdb"
)

const alice = "22222222-2222-2222-2222-222222222222"

var now = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

func govMessage(t *testing.T) []byte {
	b, err := os.ReadFile("testdata/gov_message.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStoreSurvivesARestartAndAnswersForItsContracts(t *testing.T) {
	ctx := context.Background()
	db := memdb.New()
	s, err := Open(ctx, db)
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

	s, err = Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	all := s.All()
	if len(all) != 2 || all[0].JobID != j.JobID || all[1].Seq != 2 || !all[0].Started || all[0].Providers[0].CredentialHash != "h" {
		t.Fatalf("reloaded = %+v", all)
	}

	parties, err := s.ContractParties(ctx, j.JobID)
	if err != nil || parties.UserName != "carol" || !parties.IsOwner("CAROL") || parties.IsOwner("bob") || strings.Join(parties.DataProviders, ",") != "alice,bob" {
		t.Fatalf("parties = %+v, %v", parties, err)
	}
	if _, err := s.ContractParties(ctx, "job-0-x"); !errors.Is(err, ErrNoContract) {
		t.Fatalf("unknown job: %v", err)
	}
	c, err := s.JobContract(ctx, j.JobID)
	if err != nil || c.ContractID != j.ContractID || c.FLConfig.NumRounds != 10 {
		t.Fatalf("contract = %+v, %v", c, err)
	}
	auth, err := s.GatewayAuthorization(ctx, j.JobID, now)
	if err != nil || auth.ContractID != j.ContractID || auth.JobID != j.JobID || len(auth.Parties) != 2 ||
		auth.Parties[0].ID != alice || auth.Parties[0].Name != "alice" || !auth.ValidUntil.Equal(j.ValidUntil) {
		t.Fatalf("authorization = %+v, %v", auth, err)
	}
	if _, err := s.GatewayAuthorization(ctx, j.JobID, j.ValidUntil); !errors.Is(err, ErrContractExpired) {
		t.Fatalf("ended contract: %v", err)
	}
	_, _ = s.Update(j.JobID, func(j *Job) { j.Result = ResultFailed })
	if _, err := s.GatewayAuthorization(ctx, j.JobID, now); err == nil {
		t.Fatal("authorized an ended job")
	}
	if _, err := s.JobContract(ctx, j.JobID); err == nil {
		t.Fatal("contract of an ended job")
	}
	if _, ok := s.Active(j.ContractID); ok {
		t.Fatal("an ended job is not active")
	}
}

// What Add could not save it does not keep; what Update could not save it
// keeps, and saves once the database is back.
func TestStoreWhileTheDatabaseIsAway(t *testing.T) {
	ctx := context.Background()
	db := memdb.New()
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := Parse(govMessage(t), "", now)
	db.SetDown(true)
	if err := s.Add(*j); err == nil {
		t.Fatal("added without the database")
	}
	if _, ok := s.Get(j.JobID); ok {
		t.Fatal("kept a job that was not saved")
	}
	db.SetDown(false)
	if err := s.Add(*j); err != nil {
		t.Fatal(err)
	}
	db.SetDown(true)
	if _, err := s.Update(j.JobID, func(j *Job) { j.Started = true }); err == nil {
		t.Fatal("no error for an unsaved change")
	}
	_, _ = s.Update(j.JobID, func(j *Job) { j.Message = "newest" })
	if got, _ := s.Get(j.JobID); !got.Started || got.Message != "newest" {
		t.Fatalf("memory = %+v", got)
	}
	db.SetDown(false)
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if left := s.Flush(bounded); left != 0 {
		t.Fatalf("%d jobs unsaved", left)
	}
	again, _ := Open(ctx, db)
	if got, _ := again.Get(j.JobID); !got.Started || got.Message != "newest" {
		t.Fatalf("saved = %+v", got)
	}
}
