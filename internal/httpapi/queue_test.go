package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flqueue"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/memdb"
)

func quietLog() *log.Logger { return log.New(io.Discard, "", 0) }

func TestQueueFullSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	const job = "job-1760000000001-aaaaaaaaa"
	var early []string
	w.infra.onDestroy = func(owner string) {
		// VMs go only once the result is saved and the report was tried.
		if len(w.gov.finals(job)) == 0 {
			early = append(early, "no final report before destroying "+owner)
		}
		if r, err := w.db.LoadResult(context.Background(), job, false); err != nil || r == nil {
			early = append(early, "no saved result before destroying "+owner)
		}
	}
	hold := make(chan struct{})
	w.gw.hold = hold
	w.send(contractSpec{job: job, contract: "c-happy"})

	// Everyone can follow from the first second.
	for name, role := range map[string]string{"carol": "user", "alice": "data-provider", "bob": "data-provider"} {
		runs := w.runs(name, job)
		if len(runs) != 1 || runs[0]["role"] != role || runs[0]["contractId"] != "c-happy" || runs[0]["vmName"] != "p3dx-fl-1aaaaaaaaa" {
			t.Fatalf("%s's runs = %v", name, runs)
		}
	}
	if len(w.runs("mallory", job)) != 0 {
		t.Fatal("someone else sees the runs")
	}

	w.wait("training", func() bool { return w.gov.said(job, "Training: round 2 of 3") })
	// A running session is nobody's to take apart by hand.
	code, out, _ := w.request("carol", "POST", "/p3dx/vm-provisioning/teardown", j{"jobId": job})
	if code != http.StatusConflict || out["error"] != "SESSION_RUNNING" {
		t.Fatalf("teardown of a running session: %d %v", code, out)
	}
	// Nor under another id that leads to the same VM name: an earlier job of
	// carol's here, which was refused.
	const twin = "job-9-1aaaaaaaaa"
	if got := w.deliver(twin, w.message(contractSpec{job: twin, contract: "c-happy"})); got != "ack" {
		t.Fatalf("message settled %q, want ack", got)
	}
	code, out, _ = w.request("carol", "POST", "/p3dx/vm-provisioning/teardown", j{"jobId": twin})
	if code != http.StatusConflict || out["error"] != "SESSION_RUNNING" {
		t.Fatalf("teardown of %s, which has a running session's VM name: %d %v", twin, code, out)
	}
	for _, id := range []string{"job-1aaaaaaaaa", "JOB-1AAAAAAAAA", twin} {
		if !w.srv.sessionRunning(id) {
			t.Fatalf("%s has a running session's VM name", id)
		}
	}
	close(hold)

	final := w.finished(job)
	if final.Status != "completed" || !final.Accepted || final.Output["model"] != "FedAT_CNN" ||
		final.Output["rounds"] != 3.0 || final.Output["accuracy"] != 0.8 || final.Output["loss"] != 0.5 {
		t.Fatalf("final report = %+v", final)
	}
	if len(early) > 0 {
		t.Fatal(early)
	}
	reports := w.gov.of(job)
	if reports[0].Status != "running" || reports[len(reports)-1].Status != "completed" {
		t.Fatalf("report order = %+v", reports)
	}
	for _, step := range []string{"Setting up the machines", "Connecting the data providers (0 of 2)", "Saving the result"} {
		if !w.gov.said(job, step) {
			t.Errorf("gov_layer never heard %q: %+v", step, reports)
		}
	}

	// VMs: the server's and one per provider, filed under the contract, all
	// gone again.
	events := strings.Join(w.infra.events(), "\n")
	for _, want := range []string{
		"create:carol:user:c-happy:p3dx-fl-1aaaaaaaaa", "create:alice:data-provider:c-happy:p3dx-fl-1aaaaaaaaa",
		"create:bob:data-provider:c-happy:p3dx-fl-1aaaaaaaaa", "destroy:carol", "destroy:alice", "destroy:bob",
	} {
		if !strings.Contains(events, want) {
			t.Errorf("infra manager never got %q:\n%s", want, events)
		}
	}
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
	gw := w.gw.get()
	if gw.execs != 1 || gw.joined != 2 || len(gw.denied) != 0 {
		t.Fatalf("gateway: execs=%d joined=%d refused=%v", gw.execs, gw.joined, gw.denied)
	}
	issuer, jwks := w.gw.settings()
	if issuer != w.front.URL || jwks != w.front.URL+"/p3dx/fl/gateway-keys" {
		t.Fatalf("gateway settings = %q %q", issuer, jwks)
	}
	server, _ := filepath.Glob(filepath.Join(w.vms, "127.0.0.1", "parties.json"))
	if len(server) != 1 {
		t.Fatal("no parties.json on the server VM")
	}
	for _, run := range []struct{ name, role string }{{"carol", "user"}, {"alice", "data-provider"}} {
		if !w.event(job, run.name, run.role, "Collecting output", "ok", "saved") ||
			!w.event(job, run.name, run.role, "Cleanup", "done", "") {
			t.Errorf("%s's panel lacks the end: %s", run.name, w.describe())
		}
	}
	if w.event(job, "alice", "data-provider", "Connecting to the session", "running", "gov_layer") {
		t.Error("tried to tell gov_layer about a delivered credential")
	}
	if _, key, _, _ := w.db.ServerAccess(context.Background(), job); key != nil {
		t.Error("the server VM's SSH key was kept after the session")
	}

	// The result: the consumer's only, in gov_layer's old shape.
	code, out, raw := w.request("carol", "GET", "/p3dx/fl-output/"+job, nil)
	var view floutput.View
	if code != 200 || json.Unmarshal(raw, &view) != nil || view.Status != "ready" || view.SessionID != job ||
		view.Rounds.Done != 3 || view.Rounds.Total == nil || *view.Rounds.Total != 3 || len(view.PerRound) != 3 ||
		*view.Final.Accuracy != 0.8 || view.Artifact == nil || view.FetchedAt == nil ||
		!strings.Contains(string(view.ModelSummary), `"total_params":4`) {
		t.Fatalf("output = %d %s", code, raw)
	}
	for _, key := range []string{"status", "session_id", "rounds", "final", "per_round", "artifact", "fetched_at", "model_summary"} {
		if _, ok := out[key]; !ok {
			t.Errorf("output lacks %q", key)
		}
	}
	code, _, raw = w.request("carol", "GET", "/p3dx/fl-output/"+job+"/download", nil)
	if code != 200 || string(raw) != "MODEL-"+job {
		t.Fatalf("download = %d %q", code, raw)
	}
	for _, path := range []string{"/p3dx/fl-output/" + job, "/p3dx/fl-output/" + job + "/download"} {
		if code, out, _ := w.request("alice", "GET", path, nil); code != 403 || out["error"] != "NOT_OUTPUT_OWNER" {
			t.Fatalf("provider read %s: %d %v", path, code, out)
		}
	}
	if code, _, _ := w.request("carol", "GET", "/p3dx/fl-output/job-1-nothing", nil); code != 404 {
		t.Fatalf("unknown job: %d", code)
	}
	script, _ := os.ReadFile(filepath.Join(w.vms, "127.0.0.1", "inspector.py"))
	if !bytes.Equal(script, floutput.InspectScript) {
		t.Fatal("the model inspector did not reach the server VM")
	}

	// A client VM's secret is worth nothing once its session is over, and
	// only its hash was ever saved.
	credential, _ := filepath.Glob(filepath.Join(w.vms, "10.*", "credential"))
	var cred map[string]string
	b, _ := os.ReadFile(credential[0])
	if json.Unmarshal(b, &cred) != nil || cred["aaa_url"] != w.front.URL || !strings.HasPrefix(cred["credential_id"], job+".uid-") {
		t.Fatalf("credential file = %s", b)
	}
	token := func(id, secret string) (int, any) {
		code, out, _ := w.request("", "POST", "/p3dx/fl/vm-token", j{"credential_id": id, "offline_token": secret})
		return code, out["error"]
	}
	for _, c := range []struct {
		id, secret, want string
	}{
		{cred["credential_id"], cred["offline_token"], "CREDENTIAL_EXPIRED"},
		{cred["credential_id"], "wrong", "UNKNOWN_CREDENTIAL"},
		{job + ".uid-mallory", cred["offline_token"], "UNKNOWN_CREDENTIAL"},
		{"job-9-none.uid-alice", cred["offline_token"], "UNKNOWN_CREDENTIAL"},
		{"no-dot", "x", "UNKNOWN_CREDENTIAL"},
	} {
		if code, got := token(c.id, c.secret); code != 401 || got != c.want {
			t.Errorf("vm-token %s: %d %v, want 401 %s", c.id, code, got, c.want)
		}
	}
	var saved []byte
	w.db.Do(func(d *memdb.DB) { saved, _ = json.Marshal(d.Jobs[job]) })
	if strings.Contains(string(saved), cred["offline_token"]) || !strings.Contains(string(saved), "credentialHash") {
		t.Fatalf("saved job: %s", saved)
	}
	code, _, raw = w.request("", "GET", "/p3dx/fl/gateway-keys", nil)
	if code != 200 || !strings.Contains(string(raw), `"kid"`) || strings.Contains(string(raw), `"d"`) {
		t.Fatalf("gateway keys = %d %s", code, raw)
	}
}

func TestQueueWaitsForAzureAccessThenContinues(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	const job = "job-1760000000002-aaaaaaaaa"
	body := w.message(contractSpec{job: job, contract: "c-token"})
	w.tokens("c-token", time.Hour, "alice")
	w.tokens("c-token", 10*time.Minute, "bob") // not enough to create a VM
	if got := w.deliver(job, body); got != "ack" {
		t.Fatal(got)
	}
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) == "azure_token" })
	bob := w.runs("bob", job)[0]
	if msg, _ := bob["needsMessage"].(string); !strings.Contains(msg, "renew") {
		t.Fatalf("needsMessage = %v", bob)
	}
	if w.needs("alice", job) != "" {
		t.Fatal("alice is asked for nothing")
	}
	if _, ok := w.runs("carol", job)[0]["needs"]; ok {
		t.Fatal("the consumer's run carries needs")
	}
	w.wait("the others to be told", func() bool {
		return w.event(job, "carol", "user", "Azure access", "running", "Waiting for bob to renew their Azure access") &&
			w.gov.said(job, "Waiting for bob to renew their Azure access")
	})
	if n := w.infra.count("create:"); n != 0 {
		t.Fatalf("%d VMs created without access", n)
	}
	w.tokens("c-token", time.Hour, "bob")
	if final := w.finished(job); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
	if w.needs("bob", job) != "" {
		t.Fatal("needs stayed after the token arrived")
	}
}

func TestQueueGivesUpOnAzureAccess(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.cfg.TokenWait = 300 * time.Millisecond
	w.boot()
	const job = "job-1760000000003-aaaaaaaaa"
	body := w.message(contractSpec{job: job, contract: "c-never"})
	w.tokens("c-never", time.Hour, "alice")
	w.tokens("another-contract", time.Hour, "bob") // filed elsewhere: does not count
	w.deliver(job, body)
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "bob") || strings.Contains(final.Message, "alice") {
		t.Fatalf("%+v", final)
	}
	if n := w.infra.count("create:") + w.infra.count("destroy"); n != 0 {
		t.Fatalf("infra manager was asked for VMs: %v", w.infra.events())
	}
	if w.needs("bob", job) != "" || !w.event(job, "carol", "user", "Azure access", "error", "bob") {
		t.Fatal(w.describe())
	}
}

func indexOf(events []string, prefix string) int {
	return slices.IndexFunc(events, func(e string) bool { return strings.HasPrefix(e, prefix) })
}

func TestQueueOneVMFailsWhileOthersAreBeingCreated(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	held := make(chan struct{})
	w.infra.hold["bob"] = held
	w.infra.failCreate["alice"] = "AZURE_TOKEN_EXPIRED"
	w.boot()
	const job = "job-1760000000004-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-onefails"})
	w.wait("the session to be stopping", func() bool { return w.job(job).Stopping })
	time.Sleep(300 * time.Millisecond)
	if w.infra.count("destroy") != 0 || w.job(job).Ended() {
		t.Fatalf("deleting while bob's VM is still being created: %v", w.infra.events())
	}
	w.wait("the reason to be told before bob's VM is done", func() bool {
		reports := w.gov.of(job)
		return strings.Contains(reports[len(reports)-1].Message, "Stopping the session: The Azure access of alice")
	})
	close(held)
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "Azure access of alice") ||
		strings.Contains(final.Message, "AZURE_TOKEN_EXPIRED") {
		t.Fatalf("%+v", final)
	}
	events := w.infra.events()
	if indexOf(events, "destroy:") < indexOf(events, "created:bob") || indexOf(events, "destroy:bob") < 0 {
		t.Fatalf("order: %v", events)
	}
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
	if !w.event(job, "bob", "data-provider", "Provisioning failed", "error", "alice") {
		t.Fatal(w.describe())
	}
	// The clean-up ends with "done": the session must still read as failed.
	w.wait("the clean-up on the panel", func() bool { return w.event(job, "carol", "user", "Cleanup", "done", "") })
	for _, name := range []string{"carol", "alice", "bob"} {
		if status := w.runs(name, job)[0]["status"]; status != "error" {
			t.Errorf("%s's run reads %v after the clean-up", name, status)
		}
	}
}

func TestQueueServerVMFailureReleasesWaitingClients(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	held := make(chan struct{})
	w.infra.hold["carol"] = held
	w.infra.failCreate["carol"] = "TERRAFORM_FAILED"
	w.boot() // OwnerWaitTimeout is a minute: the clients must not sit it out
	const job = "job-1760000000005-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-server"})
	w.wait("the clients to wait for the server", func() bool {
		return w.event(job, "alice", "data-provider", "Waiting for server VM", "running", "") &&
			w.event(job, "bob", "data-provider", "Waiting for server VM", "running", "")
	})
	released := time.Now()
	close(held)
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "server machine") {
		t.Fatalf("%+v", final)
	}
	if took := time.Since(released); took > 20*time.Second {
		t.Fatalf("took %s", took)
	}
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
	// The infra manager's own words stay out of the panels.
	if w.event(job, "carol", "user", "Provisioning failed", "error", "TERRAFORM_FAILED") {
		t.Fatal(w.describe())
	}
}

func TestQueueClientsNeverJoin(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.cfg.JoinWait = 500 * time.Millisecond
	w.gw.noJoin = true
	w.boot()
	const job = "job-1760000000006-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-nojoin"})
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "connected in time") {
		t.Fatalf("%+v", final)
	}
	if !w.event(job, "carol", "user", "Waiting for clients", "error", "connected in time") {
		t.Fatal(w.describe())
	}
	if w.gw.get().execs != 0 || len(w.infra.vms()) != 0 {
		t.Fatalf("execs=%d vms=%v", w.gw.get().execs, w.infra.vms())
	}
}

func TestQueueWithdrawnDuringVMCreation(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	held := make(chan struct{})
	w.infra.hold["carol"] = held
	w.boot()
	const job = "job-1760000000007-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-stop1"})
	w.wait("the VM creations", func() bool { return w.infra.count("create:") == 3 })
	w.gov.set(func(g *fakeGov) { g.stop[job] = true })
	w.wait("the session to be stopping", func() bool { return w.job(job).Stopping })
	time.Sleep(200 * time.Millisecond)
	if w.infra.count("destroy") != 0 {
		t.Fatal("deleting while the server VM is still being created")
	}
	close(held)
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "withdrawn") {
		t.Fatalf("%+v", final)
	}
	if w.gw.get().execs != 0 || len(w.infra.vms()) != 0 || w.infra.count("destroy:") != 3 {
		t.Fatalf("execs=%d infra=%v", w.gw.get().execs, w.infra.events())
	}
}

func TestQueueWithdrawnDuringTraining(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.gw.hold = make(chan struct{}) // training never ends by itself
	w.boot()
	const job = "job-1760000000008-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-stop2"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	w.gov.set(func(g *fakeGov) { g.stop[job] = true })
	final := w.finished(job)
	if final.Status != "failed" {
		t.Fatalf("%+v", final)
	}
	w.wait("execute_command to be cancelled", func() bool { return w.gw.get().stopped == 1 })
	if len(w.infra.vms()) != 0 {
		t.Fatalf("VMs left: %v", w.infra.vms())
	}
	code, out, _ := w.request("carol", "GET", "/p3dx/fl-output/"+job, nil)
	if code != 200 || out["status"] != "not_found" || out["model_summary"] != nil {
		t.Fatalf("output of a cancelled session: %d %v", code, out)
	}
}

func TestQueueJobAlreadyEndedAtGov(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.gov.ended["job-1760000000009-aaaaaaaaa"] = true
	w.gov.unknown["job-1760000000009-bbbbbbbbb"] = true
	w.boot()
	w.send(contractSpec{job: "job-1760000000009-aaaaaaaaa", contract: "c-409"})
	w.send(contractSpec{job: "job-1760000000009-bbbbbbbbb", contract: "c-404"})
	w.wait("both to be dropped", func() bool {
		return w.job("job-1760000000009-aaaaaaaaa").Result == "cancelled" &&
			w.job("job-1760000000009-bbbbbbbbb").Result == "dropped"
	})
	time.Sleep(200 * time.Millisecond)
	if n := w.infra.count("create:"); n != 0 {
		t.Fatalf("%d VMs created", n)
	}
	// 409 on a report while it runs: stop as well.
	const job = "job-1760000000009-ccccccccc"
	w.gw.set(func(g *fakeGateway) { g.hold = make(chan struct{}) })
	w.send(contractSpec{job: job, contract: "c-409-late"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	w.gov.set(func(g *fakeGov) { g.ended[job] = true })
	w.wait("the VMs to go", func() bool { return w.job(job).Result == "cancelled" && w.infra.count("destroy:") == 3 })
}

func TestQueueContractEndsDuringTraining(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.gw.hold = make(chan struct{})
	w.boot()
	const job = "job-1760000000010-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-ends", validFor: 6 * time.Second})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	final := w.finished(job)
	if final.Status != "failed" || final.Message != "The contract ended before training finished." {
		t.Fatalf("%+v", final)
	}
	if len(w.infra.vms()) != 0 || w.gw.get().stopped != 1 {
		t.Fatalf("vms=%v stopped=%d", w.infra.vms(), w.gw.get().stopped)
	}
}

func TestQueueTrainingFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.gw.fail = true
	w.boot()
	const job = "job-1760000000011-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-trainfail"})
	final := w.finished(job)
	if final.Status != "failed" || strings.Contains(final.Message, "Traceback") ||
		w.event(job, "carol", "user", "FL session", "error", "Traceback") {
		t.Fatalf("%+v\n%s", final, w.describe())
	}
	if !w.event(job, "carol", "user", "FL session", "error", "training stopped") || len(w.infra.vms()) != 0 {
		t.Fatal(w.describe())
	}
}

func TestQueueResultCannotBeSaved(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	must(os.WriteFile(filepath.Join(w.vms, "output-fails"), nil, 0o644))
	var triesAtDestroy []int
	tries := func() int {
		b, _ := os.ReadFile(filepath.Join(w.vms, "output-tries"))
		return strings.Count(string(b), "ls")
	}
	w.infra.onDestroy = func(string) { triesAtDestroy = append(triesAtDestroy, tries()) }
	w.boot()
	const job = "job-1760000000012-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-nosave"})
	final := w.finished(job)
	if final.Status != "failed" || final.Message != "Training finished, but the result could not be saved." || final.Output != nil {
		t.Fatalf("%+v", final)
	}
	if tries() != 3 || slices.Min(triesAtDestroy) != 3 || len(w.infra.vms()) != 0 {
		t.Fatalf("tries=%d at destroy=%v vms=%v", tries(), triesAtDestroy, w.infra.vms())
	}
}

// The model is only on the server VM until it is saved, so a database that is
// away for a while must not cost the session its result.
func TestQueueResultOutlastsADatabaseOutage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.db.Do(func(d *memdb.DB) { d.RefusedResults = 8 })
	w.boot()
	left := -1 // refusals still to come when the first VM was deleted
	w.infra.onDestroy = func(string) {
		if left < 0 {
			w.db.Do(func(d *memdb.DB) { left = d.RefusedResults })
		}
	}
	const job = "job-1760000000060-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-outage"})
	final := w.finished(job)
	if final.Status != "completed" || final.Output == nil || left != 0 {
		t.Fatalf("%+v, %d refusals left at the first deletion", final, left)
	}
	if code, _, _ := w.request("carol", "GET", "/p3dx/fl-output/"+job+"/download", nil); code != http.StatusOK {
		t.Fatalf("download: %d", code)
	}
}

// A certificate that is not on record is never used: securing the gateway
// waits for the database, until the session is stopped.
func TestQueueCertificateWaitsForTheDatabase(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.db.Do(func(d *memdb.DB) { d.RefusedCertificates = 2 })
	w.boot()
	const job = "job-1760000000062-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-cert"})
	if final := w.finished(job); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
	refusals := func() (n int) { w.db.Do(func(d *memdb.DB) { n = d.RefusedCertificates }); return }
	const many = 1 << 30
	w.db.Do(func(d *memdb.DB) { d.RefusedCertificates = many })
	const stopped = "job-1760000000063-aaaaaaaaa"
	w.send(contractSpec{job: stopped, contract: "c-cert-stop"})
	w.wait("a refused certificate", func() bool { return refusals() < many })
	w.gov.set(func(g *fakeGov) { g.stop[stopped] = true })
	if final := w.finished(stopped); final.Status != "failed" || !strings.Contains(final.Message, "withdrawn") || len(w.infra.vms()) != 0 {
		t.Fatalf("%+v vms=%v", final, w.infra.vms())
	}
}

// Not for ever: the VMs cost money.
func TestQueueResultOutageHasAnEnd(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.db.Do(func(d *memdb.DB) { d.RefusedResults = 1 << 30 })
	w.boot()
	w.srv.runner.Waits.OutputStore = 200 * time.Millisecond
	const job = "job-1760000000061-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-outage-long"})
	final := w.finished(job)
	if final.Status != "failed" || final.Message != "Training finished, but the result could not be saved." || len(w.infra.vms()) != 0 {
		t.Fatalf("%+v vms=%v", final, w.infra.vms())
	}
}

func TestQueueGovDownThenBack(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.gov.down = true
	w.boot()
	const job = "job-1760000000013-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-down"})
	// The session runs and its VMs go although nothing gets through.
	w.wait("the VMs to go", func() bool { return w.infra.count("destroy:") == 3 })
	w.wait("the job to end", func() bool { return w.job(job).Ended() })
	if !w.job(job).ReportPending || len(w.gov.of(job)) != 0 {
		t.Fatalf("job=%+v reports=%v", w.job(job), w.gov.of(job))
	}
	// Kept across a restart too.
	w.crash()
	w.boot()
	w.gov.set(func(g *fakeGov) { g.down = false })
	final := w.finished(job)
	if final.Status != "completed" || final.Output["rounds"] != 3.0 {
		t.Fatalf("%+v", final)
	}
	time.Sleep(300 * time.Millisecond)
	if reports := w.gov.of(job); len(reports) != 1 {
		t.Fatalf("reports = %+v", reports)
	}
}

func TestQueueRestartWhileWaiting(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	const job, queued = "job-1760000000014-aaaaaaaaa", "job-1760000000014-bbbbbbbbb"
	body := w.message(contractSpec{job: job, contract: "c-wait"})
	w.tokens("c-wait", time.Hour, "alice")
	w.deliver(job, body)
	w.send(contractSpec{job: queued, contract: "c-queued"})
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) == "azure_token" })
	before := w.runs("carol", job)

	w.crash()
	w.boot()

	after := w.runs("carol", job)
	if len(after) != 1 || after[0]["token"] != before[0]["token"] || after[0]["status"] == "error" {
		t.Fatalf("runs after the restart: %v (before %v)", after, before)
	}
	if w.event(job, "carol", "user", "Provisioning failed", "error", "") {
		t.Fatal(w.describe())
	}
	w.wait("bob to be asked again", func() bool { return w.needs("bob", job) == "azure_token" })
	if w.infra.count("create:") != 0 {
		t.Fatal("the queued job overtook the waiting one")
	}
	w.tokens("c-wait", time.Hour, "bob")
	if final := w.finished(job); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
	if final := w.finished(queued); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
}

func TestQueueRestartDuringSession(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	held := make(chan struct{})
	w.infra.hold["alice"] = held // still being created when the process stops
	w.boot()
	const job, queued = "job-1760000000015-aaaaaaaaa", "job-1760000000015-bbbbbbbbb"
	w.send(contractSpec{job: job, contract: "c-restart"})
	w.send(contractSpec{job: queued, contract: "c-after", providers: []string{"dave"}, consumer: "erin"})
	w.wait("the VM creations", func() bool {
		return w.infra.count("create:") == 3 && w.infra.count("created:") == 2 && len(w.job(job).InfraJobs) == 3
	})

	w.crash()
	w.boot()

	time.Sleep(300 * time.Millisecond)
	if w.job(job).Ended() || w.infra.count("destroy") != 0 || w.infra.count("create:") != 3 {
		t.Fatalf("did not wait for the creation still running:\n%s", w.describe())
	}
	close(held)
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "restarted during the session") {
		t.Fatalf("%+v", final)
	}
	events := w.infra.events()
	if indexOf(events, "destroy:alice") < indexOf(events, "created:alice") || indexOf(events, "destroy:alice") < 0 {
		t.Fatalf("order: %v", events)
	}
	if w.event(job, "carol", "user", "Provisioning failed", "error", "Orchestrator restarted") ||
		!w.event(job, "bob", "data-provider", "Provisioning failed", "error", "Please start it again") {
		t.Fatal(w.describe())
	}
	if final := w.finished(queued); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
}

func TestQueueDuplicateMessageAndSecondJob(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hold := make(chan struct{})
	w.gw.hold = hold
	w.boot()
	const first, second = "job-1760000000016-aaaaaaaaa", "job-1760000000016-bbbbbbbbb"
	body := w.message(contractSpec{job: first, contract: "c-dup"})
	w.tokens("c-dup", time.Hour, "alice", "bob")
	w.deliver(first, body)
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	if got := w.deliver(first, body); got != "ack" {
		t.Fatalf("redelivery: %q", got)
	}
	w.send(contractSpec{job: second, contract: "c-dup"})
	final := w.finished(second)
	if final.Status != "failed" || final.Message != "A session for this contract is already running." {
		t.Fatalf("%+v", final)
	}
	if !w.event(second, "carol", "user", "Starting", "error", "already running") {
		t.Fatal(w.describe())
	}
	close(hold)
	if final := w.finished(first); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
	if got := w.deliver(first, body); got != "ack" {
		t.Fatalf("redelivery after the end: %q", got)
	}
	time.Sleep(200 * time.Millisecond)
	if w.infra.count("create:") != 3 || w.gw.get().execs != 1 || len(w.gov.finals(first)) != 1 {
		t.Fatalf("ran again: %v", w.infra.events())
	}
}

func TestQueueRunsOneSessionAtATime(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hold := make(chan struct{})
	w.gw.hold = hold
	w.boot()
	const first, second, third = "job-1760000000017-aaaaaaaaa", "job-1760000000017-bbbbbbbbb", "job-1760000000017-ccccccccc"
	w.send(contractSpec{job: first, contract: "c-one"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	w.send(contractSpec{job: second, contract: "c-two"})
	w.send(contractSpec{job: third, contract: "c-three"})
	w.wait("the second to say it waits", func() bool {
		return w.gov.said(second, "Waiting for another session to finish") &&
			w.event(second, "alice", "data-provider", "Starting", "running", "Waiting for another session to finish")
	})
	// A waiting job can be withdrawn without ever running.
	w.gov.set(func(g *fakeGov) { g.stop[third] = true })
	w.wait("the third to be cancelled", func() bool { return w.job(third).Result == "cancelled" })
	if n := w.infra.count("create:"); n != 3 {
		t.Fatalf("%d VMs created while one session runs", n)
	}
	w.gw.set(func(g *fakeGateway) { g.hold = nil })
	close(hold)
	for _, job := range []string{first, second} {
		if final := w.finished(job); final.Status != "completed" {
			t.Fatalf("%s: %+v", job, final)
		}
	}
	events := strings.Join(w.infra.events(), "\n")
	if w.infra.count("create:") != 6 || !strings.Contains(events, "p3dx-fl-7aaaaaaaaa") || !strings.Contains(events, "p3dx-fl-7bbbbbbbbb") {
		t.Fatalf("VM names must differ between sessions: %s", events)
	}
}

func TestQueueLeftoverMachine(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.infra.destroyFail["bob"] = "TERRAFORM_FAILED"
	w.boot()
	const first, second, third = "job-1760000000018-aaaaaaaaa", "job-1760000000018-bbbbbbbbb", "job-1760000000018-ccccccccc"
	w.send(contractSpec{job: first, contract: "c-left1"})
	w.wait("the first to end with bob's VM left", func() bool {
		return len(w.gov.finals(first)) == 1 && w.infra.count("destroy-failed:bob") == 1
	})
	w.send(contractSpec{job: second, contract: "c-left2"})
	final := w.finished(second)
	if final.Status != "failed" || !strings.Contains(final.Message, "bob") || strings.Contains(final.Message, "alice") {
		t.Fatalf("%+v", final)
	}
	if w.infra.count("destroy-failed:bob") != 2 || w.infra.count("create:") != 3 {
		t.Fatalf("expected one more try and no new VMs: %v", w.infra.events())
	}
	w.infra.set(func(f *fakeInfra) { delete(f.destroyFail, "bob") })
	w.send(contractSpec{job: third, contract: "c-left3"})
	if final := w.finished(third); final.Status != "completed" {
		t.Fatalf("%+v", final)
	}
	events := w.infra.events()
	if indexOf(events, "destroy:bob") > indexOf(events[3:], "create:carol:user:c-left3")+3 || len(w.infra.vms()) != 0 {
		t.Fatalf("the leftover goes before the new VMs: %v", events)
	}
}

func TestQueueCleanupWaitsForAzureAccessAndRetries(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hold := make(chan struct{})
	w.gw.hold = hold
	w.boot()
	const job = "job-1760000000019-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-cleanup"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	// bob's access runs out during the training.
	w.tokens("c-cleanup", -time.Minute, "bob")
	w.infra.set(func(f *fakeInfra) { f.destroyFail["bob"] = "AZURE_TOKEN_NEEDED" })
	close(hold)
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) == "azure_token" })
	if msg, _ := w.runs("bob", job)[0]["needsMessage"].(string); !strings.Contains(msg, "still running") {
		t.Fatalf("needsMessage = %q", msg)
	}
	if w.needs("alice", job) != "" || len(w.gov.finals(job)) != 1 {
		t.Fatal(w.describe())
	}
	failed := func() int { return w.infra.count("destroy-failed:bob") }
	time.Sleep(300 * time.Millisecond)
	if failed() != 1 {
		t.Fatalf("retried without a usable token: %d", failed())
	}
	// A new token Azure refuses is tried once, not over and over.
	w.tokens("c-cleanup", time.Hour, "bob")
	w.wait("one retry", func() bool { return failed() == 2 })
	time.Sleep(400 * time.Millisecond)
	if failed() != 2 || w.needs("bob", job) != "azure_token" {
		t.Fatalf("hammering: %d tries\n%s", failed(), w.describe())
	}
	w.infra.set(func(f *fakeInfra) { delete(f.destroyFail, "bob") })
	w.tokens("c-cleanup", 2*time.Hour, "bob")
	w.finished(job)
	if w.needs("bob", job) != "" || len(w.infra.vms()) != 0 {
		t.Fatalf("needs=%q vms=%v", w.needs("bob", job), w.infra.vms())
	}
}

// A token that could not be tried (the deletion did not start) is not used up.
func TestQueueCleanupKeepsATokenItCouldNotTry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hold := make(chan struct{})
	w.gw.hold = hold
	w.boot()
	const job = "job-1760000000022-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-notry"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	w.tokens("c-notry", -time.Minute, "bob")
	w.infra.set(func(f *fakeInfra) { f.destroyFail["bob"] = "AZURE_TOKEN_NEEDED" })
	close(hold)
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) == "azure_token" && !w.srv.teardown.Running(job) })
	// The infra manager cannot list the VMs just as bob renews.
	w.infra.set(func(f *fakeInfra) { delete(f.destroyFail, "bob"); f.listDown = true })
	w.tokens("c-notry", time.Hour, "bob")
	time.Sleep(300 * time.Millisecond)
	w.infra.set(func(f *fakeInfra) { f.listDown = false })
	w.finished(job)
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
}

// Only a new token for this contract starts the deletion again, not one the
// provider gave for another contract.
func TestQueueCleanupRetriesWithThisContractsNewToken(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	hold := make(chan struct{})
	w.gw.hold = hold
	w.boot()
	const job = "job-1760000000023-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-own"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	w.tokens("c-own", -time.Minute, "bob")
	w.tokens("another-contract", 85*time.Minute, "bob")
	w.infra.set(func(f *fakeInfra) { f.destroyFail["bob"] = "AZURE_TOKEN_NEEDED" })
	close(hold)
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) != "" })
	time.Sleep(10 * w.srv.runner.Waits.Cleanup) // several looks at the stored tokens
	if n := w.infra.count("destroy-failed:bob"); n != 1 {
		t.Fatalf("%d deletions tried, want 1: a token given for another contract must not be used", n)
	}
	w.infra.set(func(f *fakeInfra) { delete(f.destroyFail, "bob") })
	w.tokens("c-own", 70*time.Minute, "bob")
	w.finished(job)
	if left := w.infra.vms(); len(left) != 0 || w.needs("bob", job) != "" {
		t.Fatalf("VMs left: %v, needs %q", left, w.needs("bob", job))
	}
}

// A deletion that failed for anything but an expired token is run again by
// itself, but not all the time.
func TestQueueCleanupRunsAFailedDeletionAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.infra.destroyFail["bob"] = "TERRAFORM_FAILED"
	w.tune = func(s *Server) { s.runner.Waits.Redelete = time.Second }
	w.boot()
	const job = "job-1760000000024-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-again"})
	w.wait("bob's deletion to fail", func() bool { return w.infra.count("destroy-failed:bob") > 0 })
	from := time.Now()
	time.Sleep(1500 * time.Millisecond)
	// About one a second; without the pause it would be dozens.
	if n := w.infra.count("destroy-failed:bob"); n > int(time.Since(from)/time.Second)+3 {
		t.Fatalf("%d tries in %s", n, time.Since(from))
	}
	// Said once on each panel, in plain words, however often it is tried.
	if w.panelsSay(job, "TERRAFORM_FAILED") || !w.panelsSay(job, "keeps trying by itself") {
		t.Fatal(w.describe())
	}
	for _, run := range w.srv.store.JobRuns(job) {
		steps := map[string]int{}
		panel, _ := w.srv.store.Get(run.Token)
		for _, e := range panel.Events {
			if steps[e.Step]++; strings.HasPrefix(e.Step, "Cleanup") && steps[e.Step] > 1 {
				t.Fatalf("%q is on the panel more than once:\n%s", e.Step, w.describe())
			}
		}
	}
	w.infra.set(func(f *fakeInfra) { delete(f.destroyFail, "bob") })
	w.finished(job)
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
}

// The answer to a VM creation is lost: nobody has its job id, but the infra
// manager lists the VM, so it is waited for and deleted.
func TestQueueAVMWhoseCreationAnswerWasLostIsDeleted(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	release := make(chan struct{})
	w.infra.hold["bob"], w.infra.loseReply = release, "bob"
	w.tune = func(s *Server) { s.teardown.BusyRetry = 20 * time.Millisecond }
	w.boot()
	const job = "job-1760000000029-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-lost"})
	w.wait("a deletion refused while bob's VM is being created", func() bool { return w.infra.count("destroy-busy:bob") > 0 })
	close(release)
	if final := w.finished(job); final.Status != "failed" {
		t.Fatalf("%+v", final)
	}
	if left := w.infra.vms(); len(left) != 0 || w.infra.count("destroy:bob") != 1 {
		t.Fatalf("VMs left: %v %v", left, w.infra.events())
	}
}

// Killed during the deletions, and the infra manager cannot be reached at the
// next start: the record still says "running" although nothing runs it.
func TestQueueCleanupTakesUpADeletionThatDied(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.infra.destroyFail["bob"] = "TERRAFORM_FAILED"
	w.tune = func(s *Server) { s.runner.Waits.Redelete = time.Second }
	w.boot()
	const job = "job-1760000000025-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-died"})
	w.wait("bob's deletion to fail", func() bool { return w.infra.count("destroy-failed:bob") > 0 })
	w.crash()
	w.wait("the deletion to stop", func() bool { return !w.srv.teardown.Running(job) })
	w.db.Do(func(d *memdb.DB) {
		rec := d.Teardowns[job]
		rec.Status, rec.UpdatedAt = "running", "2026-01-01T00:00:00Z"
		for _, p := range rec.Parts {
			if p.Username == "bob" {
				p.Status = "deleting"
			}
		}
		d.Teardowns[job] = rec
	})
	w.infra.set(func(f *fakeInfra) { delete(f.destroyFail, "bob"); f.listDown = true })
	w.boot()
	time.Sleep(300 * time.Millisecond) // resuming it at the start fails
	w.infra.set(func(f *fakeInfra) { f.listDown = false })
	w.finished(job)
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}
}

// The infra manager refuses to delete a VM it is still creating (when a
// creation's reply was lost, say): the deletion waits for it.
func TestQueueDeletionWaitsWhileTheVMIsBeingCreated(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.infra.busy["bob"] = 2
	w.tune = func(s *Server) { s.teardown.BusyRetry = 20 * time.Millisecond }
	w.boot()
	const job = "job-1760000000026-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-busy"})
	w.finished(job)
	if left := w.infra.vms(); len(left) != 0 || w.infra.count("destroy-busy:bob") != 2 {
		t.Fatalf("VMs left: %v, infra %v", left, w.infra.events())
	}
}

// Killed while a job that had not started was being ended: it must not carry
// on, as its machines would get nothing.
func TestQueueRestartWhileAWaitingJobWasEnding(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	const job = "job-1760000000027-aaaaaaaaa"
	body := w.message(contractSpec{job: job, contract: "c-ending"})
	w.tokens("c-ending", time.Hour, "alice")
	w.deliver(job, body)
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) == "azure_token" })
	w.crash()
	w.db.Do(func(d *memdb.DB) {
		saved := d.Jobs[job]
		saved.Stopping = true
		d.Jobs[job] = saved
	})
	w.tokens("c-ending", time.Hour, "bob")
	w.boot()
	final := w.finished(job)
	if final.Status != "failed" || !strings.Contains(final.Message, "restarted") || w.infra.count("create:") != 0 {
		t.Fatalf("%+v %v", final, w.infra.events())
	}
}

// The infra manager's own error text stays in the log.
func TestQueueInfraErrorTextStaysOffThePanels(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.infra.failCreate["carol"] = "AZURE_SERVER_NOT_CONFIGURED"
	w.boot()
	const job = "job-1760000000028-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-text"})
	if final := w.finished(job); final.Status != "failed" || !strings.Contains(final.Message, "server machine") {
		t.Fatalf("%+v", final)
	}
	if w.panelsSay(job, "AZURE_SERVER_NOT_CONFIGURED") || !w.panelsSay(job, "server machine could not be set up") {
		t.Fatal(w.describe())
	}
}

func TestQueueBadMessages(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	const job = "job-1760000000020-aaaaaaaaa"
	good := w.message(contractSpec{job: job, contract: "c-bad"})
	for name, c := range map[string]struct {
		id   string
		body []byte
	}{
		"not JSON":         {job, []byte("not json")},
		"no contract":      {job, []byte(`{}`)},
		"another id":       {"job-2-zzz", good},
		"a path as job id": {"", bytes.ReplaceAll(good, []byte(job), []byte("job-../../x"))},
	} {
		if got := w.deliver(c.id, c.body); got != "reject requeue=false" {
			t.Errorf("%s: settled %q", name, got)
		}
	}
	if len(w.srv.jobs.All()) != 0 {
		t.Fatalf("saved: %+v", w.srv.jobs.All())
	}

	// A readable message about an impossible contract is answered, not requeued.
	separate := func(c map[string]any) {
		parties := c["parties"].(map[string]any)
		parties["infra_provider"] = []any{j{"userId": "uid-host", "name": "host", "config": j{"forProvider": "uid-alice"}}}
	}
	for id, c := range map[string]struct {
		spec contractSpec
		want string
	}{
		"job-1760000000020-bbbbbbbbb": {contractSpec{contract: "c-b", change: separate}, "their own machine"},
		"job-1760000000020-ccccccccc": {contractSpec{contract: "c-c", providers: []string{"averyveryverylongname-one", "averyveryverylongname-two"}}, "too alike"},
		"job-1760000000020-ddddddddd": {contractSpec{contract: "c-d", change: func(c map[string]any) { c["technique"] = "TEE" }}, "not for federated learning"},
	} {
		c.spec.job = id
		if got := w.deliver(id, w.message(c.spec)); got != "ack" {
			t.Fatalf("%s: settled %q", id, got)
		}
		final := w.finished(id)
		if final.Status != "failed" || !strings.Contains(final.Message, c.want) {
			t.Fatalf("%s: %+v", id, final)
		}
		if !w.event(id, "carol", "user", "Starting", "error", c.want) {
			t.Fatal(w.describe())
		}
	}

	// A database that is away: the message goes back.
	w.db.SetDown(true)
	got := w.deliver(job, good)
	w.db.SetDown(false)
	if got != "nack requeue=true" {
		t.Fatalf("unsaved message settled %q", got)
	}
	if _, ok := w.srv.jobs.Get(job); ok {
		t.Fatal("kept a job that was not saved")
	}
	if w.infra.count("create:") != 0 {
		t.Fatal(w.infra.events())
	}
}

// Not parallel: it captures the process's output.
func TestQueueNoSecretsAnywhere(t *testing.T) {
	var logged bytes.Buffer
	lines, pipe, err := os.Pipe() // provisioning prints to stdout
	must(err)
	stdout := os.Stdout
	printed := make(chan []byte)
	go func() { b, _ := io.ReadAll(lines); printed <- b }()
	var logs syncBuffer
	log.SetOutput(&logs)
	os.Stdout = pipe
	restore := func() {
		if os.Stdout == pipe {
			os.Stdout = stdout
			log.SetOutput(os.Stderr)
			_ = pipe.Close()
			logged.Write(<-printed)
		}
	}
	defer restore()

	w := newWorld(t)
	hold := make(chan struct{})
	w.gw.hold = hold
	w.boot()
	ctx, cancel := context.WithCancel(context.Background())
	consumer := &flqueue.Consumer{URL: w.cfg.RMQURL, Queue: w.cfg.RMQQueue, Accept: w.srv.runner.Accept}
	consumed := make(chan struct{})
	go func() { consumer.Run(ctx); close(consumed) }()

	const job = "job-1760000000021-aaaaaaaaa"
	w.send(contractSpec{job: job, contract: "c-secret"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	w.runs("carol", job)
	w.runs("alice", job)
	w.infra.set(func(f *fakeInfra) { f.destroyFail["bob"] = "TERRAFORM_FAILED" })
	close(hold)
	w.wait("the end", func() bool {
		return len(w.gov.finals(job)) == 1 && w.infra.count("destroy:") == 2 && !w.srv.teardown.Running(job)
	})
	for _, path := range []string{"/p3dx/fl-output/" + job, "/p3dx/vm-provisioning/teardown?jobId=" + job} {
		w.request("carol", "GET", path, nil)
	}
	w.request("", "GET", "/p3dx/fl/gateway-keys", nil)
	w.request("", "POST", "/p3dx/fl/vm-token", j{"credential_id": job + ".uid-alice", "offline_token": "guess"})
	cancel()
	<-consumed
	w.crash()
	restore()

	secrets := append(w.gw.get().secrets, keycloakSecret, serviceToken, infraKey, rmqPassword, "PRIVATE KEY")
	if len(secrets) < 8 {
		t.Fatalf("the test saw too few secrets to prove anything: %d", len(secrets))
	}
	places := map[string]string{"log": logs.String(), "stdout": logged.String()}
	w.mu.Lock()
	places["HTTP answers"] = strings.Join(w.responses, "\n")
	w.mu.Unlock()
	for _, r := range w.gov.of(job) {
		places["reports to gov_layer"] += r.Message
	}
	ssh, _ := os.ReadFile(filepath.Join(w.vms, "ssh.log"))
	places["ssh command lines"] = string(ssh)
	// What is kept in the clear: everything but the keys, which the real
	// database encrypts (internal/postgres tests that).
	w.db.Do(func(d *memdb.DB) {
		b, err := json.Marshal([]any{d.Jobs, d.Runs, d.Teardowns, d.Certificates, d.Results})
		must(err)
		places["database"] = string(b)
	})
	_ = filepath.WalkDir(w.root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path == w.vms: // the VMs are where the secrets belong
			return filepath.SkipDir
		case d.IsDir():
			return nil
		}
		b, _ := os.ReadFile(path)
		places[path] = string(b)
		return nil
	})
	// Nothing is left of the key files ssh read.
	if left, _ := os.ReadDir(w.cfg.TempDir()); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
	for _, want := range []string{"log", "stdout", "HTTP answers", "database"} {
		if places[want] == "" {
			t.Fatalf("nothing captured from %s", want)
		}
	}
	if !strings.Contains(places["log"], "queue \"fl-request\" not available") {
		t.Error("the queue consumer logged nothing")
	}
	for place, content := range places {
		for _, secret := range secrets {
			if strings.Contains(content, secret) {
				t.Errorf("%s holds the secret %.12s…", place, secret)
			}
		}
	}
}

func routes(t *testing.T, s *Server) []string {
	var out []string
	must(chi.Walk(s.Handler().(chi.Router), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		out = append(out, method+" "+route)
		return nil
	}))
	sort.Strings(out)
	return out
}

func TestRoutes(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	want := []string{
		"GET /p3dx/fl-output/{jobId}", "GET /p3dx/fl-output/{jobId}/download", "GET /p3dx/fl/gateway-keys",
		"GET /p3dx/gateway-ca-cert", "GET /p3dx/vm-provisioning/private-key", "GET /p3dx/vm-provisioning/runs",
		"GET /p3dx/vm-provisioning/stream", "GET /p3dx/vm-provisioning/teardown",
		"POST /p3dx/fl/vm-token", "POST /p3dx/vm-provisioning/teardown",
	}
	if got := routes(t, w.srv); !slices.Equal(got, want) {
		t.Fatalf("routes = %q", got)
	}
	// Nobody starts or changes a session by hand.
	for _, path := range []string{"auto-create", "token", "events"} {
		if code, _, _ := w.request("carol", "POST", "/p3dx/vm-provisioning/"+path, j{}); code != 404 {
			t.Errorf("%s: %d", path, code)
		}
	}
	for _, path := range []string{"/p3dx/internal/vm-credentials", "/p3dx/internal/register-expected-providers",
		"/p3dx/internal/fl/teardown-retry", "/p3dx/fl-output/job-1-x/collect"} {
		if code, _, _ := w.request("", "POST", path, j{}); code != 404 {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code, _, _ := w.request("", "GET", "/p3dx/fl-output/job-1-x", nil); code != 401 {
		t.Errorf("result without a token: %d", code)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// No VM is made before it is on record that there may be some: the session
// waits for the database, and client VMs' tokens are answered meanwhile.
func TestQueueNoVMsUntilTheStartIsSaved(t *testing.T) {
	t.Parallel()
	w := newWorld(t).boot()
	const job = "job-1760000000050-aaaaaaaaa"
	body := w.message(contractSpec{job: job, contract: "c-wait"})
	w.tokens("c-wait", time.Hour, "alice")
	if got := w.deliver(job, body); got != "ack" {
		t.Fatal(got)
	}
	w.wait("bob to be asked", func() bool { return w.needs("bob", job) == "azure_token" })
	w.db.FailJobSaves(true)
	w.tokens("c-wait", time.Hour, "bob")
	w.wait("the start", func() bool { return w.job(job).Started })
	time.Sleep(300 * time.Millisecond)
	if n := w.infra.count("create:"); n != 0 {
		t.Fatalf("%d VMs made while the start was not saved", n)
	}
	code, out, _ := w.request("", "POST", "/p3dx/fl/vm-token", j{"credential_id": job + ".uid-alice", "offline_token": "guess"})
	if code != http.StatusUnauthorized || out["error"] != "UNKNOWN_CREDENTIAL" {
		t.Fatalf("vm-token while the job cannot be saved: %d %v", code, out)
	}
	if len(w.runs("carol", job)) != 1 {
		t.Fatal("the panels stopped answering")
	}
	w.db.FailJobSaves(false)
	if final := w.finished(job); final.Status != "completed" {
		t.Fatalf("%+v %s", final, w.describe())
	}
}
