package flrun

// The job rules are tested as whole sessions in internal/httpapi
// (queue_test.go); here are the parts that stand alone.

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
)

func TestWaitsDefaults(t *testing.T) {
	r := New(Options{}, Waits{Token: time.Minute})
	w := r.Waits
	if w.Token != time.Minute || w.TokenPoll != 10*time.Second || w.Report != 2*time.Minute || w.Creation != 90*time.Minute ||
		w.ReportRetry <= 0 || w.ReportTimeout <= 0 || w.OutputRetry <= 0 || w.Cleanup <= 0 || w.CreationRetry <= 0 || w.Leftover <= 0 || w.Redelete != 5*time.Minute {
		t.Fatalf("waits = %+v", w)
	}
}

func TestMessagesForPeople(t *testing.T) {
	for want, list := range map[string][]string{"": nil, "a": {"a"}, "a and b": {"a", "b"}, "a, b and c": {"a", "b", "c"}} {
		if got := names(list); got != want {
			t.Errorf("names(%v) = %q", list, got)
		}
	}
	if connecting(1, 2) != "Connecting the data providers (1 of 2)" || training(0, 10) != "Starting the training" ||
		training(3, 10) != "Training: round 3 of 10" {
		t.Error("progress messages changed")
	}
}

// Whatever the infra manager or ssh said stays in the log.
func TestCreationFailureSaysWhoWithoutDetails(t *testing.T) {
	provider := provisioning.RunAutoProvisionInput{Username: "bob", Role: "data-provider"}
	for _, c := range []struct {
		in   provisioning.RunAutoProvisionInput
		err  error
		want string
	}{
		{provider, &infraclient.Error{Code: "AZURE_TOKEN_EXPIRED", Message: "SECRET"}, "access of bob did not work"},
		{provider, &infraclient.Error{Code: "AZURE_ACCESS_MISSING", Message: "SECRET"}, "access of bob did not work"},
		{provider, &infraclient.Error{Code: "AZURE_TARGET_AMBIGUOUS", Message: "SECRET"}, "one place"},
		{provider, &infraclient.Error{Code: "TERRAFORM_FAILED", Message: "SECRET"}, "machine for bob"},
		{provider, fmt.Errorf("ssh: SECRET"), "machine for bob"},
		{provisioning.RunAutoProvisionInput{Username: "carol", Role: "user"}, errors.New("SECRET"), "server machine"},
	} {
		got := creationFailure(c.in, c.err).Error()
		if !strings.Contains(got, c.want) || strings.Contains(got, "SECRET") {
			t.Errorf("%v: %q", c.err, got)
		}
	}
}

func TestNeedsIgnoresTheNamesCase(t *testing.T) {
	r := New(Options{}, Waits{})
	r.setNeeds("job-1", []string{"Alice"}, "renew")
	if r.Needs("job-1", "alice") != "renew" || r.Needs("job-1", "bob") != "" || r.Needs("job-2", "alice") != "" {
		t.Fatal("wrong needs")
	}
	r.setNeeds("job-1", nil, "")
	if r.Needs("job-1", "alice") != "" {
		t.Fatal("needs stayed")
	}
}
