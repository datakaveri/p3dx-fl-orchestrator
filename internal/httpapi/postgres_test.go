package httpapi

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postgres"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postgres/pgtest"
)

// Whole sessions of the real server on PostgreSQL, with a restart during one
// and after the other (FL_TEST_DATABASE_URL).
func TestQueueSessionsOnPostgres(t *testing.T) {
	t.Parallel()
	url := pgtest.New(t)
	db, err := postgres.Open(context.Background(), url, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	w := newWorld(t)
	w.real = db
	w.boot()
	_, _, ca := w.request("", "GET", "/p3dx/gateway-ca-cert", nil)
	_, _, keys := w.request("", "GET", "/p3dx/fl/gateway-keys", nil)

	// Stopped during training: the job fails at the next start, its VMs go.
	const lost = "job-1760000000040-aaaaaaaaa"
	w.gw.hold = make(chan struct{})
	w.send(contractSpec{job: lost, contract: "c-pg-lost"})
	w.wait("training", func() bool { return w.gw.get().execs == 1 })
	token := w.runs("carol", lost)[0]["token"].(string)
	w.crash()
	close(w.gw.hold)
	w.gw.hold = nil
	w.boot()
	if final := w.finished(lost); final.Status != "failed" || !strings.Contains(final.Message, "restarted") {
		t.Fatalf("%+v", final)
	}
	if left := w.infra.vms(); len(left) != 0 {
		t.Fatalf("VMs left: %v", left)
	}

	const job = "job-1760000000041-bbbbbbbbb"
	w.send(contractSpec{job: job, contract: "c-pg"})
	if final := w.finished(job); final.Status != "completed" {
		t.Fatalf("%+v %s", final, w.describe())
	}
	w.crash()
	w.boot()

	if _, _, again := w.request("", "GET", "/p3dx/gateway-ca-cert", nil); string(again) != string(ca) {
		t.Fatal("the CA certificate changed")
	}
	if _, _, again := w.request("", "GET", "/p3dx/fl/gateway-keys", nil); string(again) != string(keys) {
		t.Fatal("the signing key changed")
	}
	code, out, raw := w.request("carol", "GET", "/p3dx/fl-output/"+job, nil)
	if code != 200 || out["status"] != "ready" || !strings.Contains(string(raw), `"total_params":4`) {
		t.Fatalf("output = %d %s", code, raw)
	}
	if code, _, raw := w.request("carol", "GET", "/p3dx/fl-output/"+job+"/download", nil); code != 200 || string(raw) != "MODEL-"+job {
		t.Fatalf("download = %d %q", code, raw)
	}
	if code, _, raw := w.request("carol", "GET", "/p3dx/vm-provisioning/teardown?jobId="+job, nil); code != 200 ||
		!strings.Contains(string(raw), `"status":"done"`) {
		t.Fatalf("teardown = %d %s", code, raw)
	}
	if len(w.runs("alice", job)) != 1 || !w.event(job, "carol", "user", "Cleanup", "done", "") {
		t.Fatal(w.describe())
	}

	dump := pgtest.Dump(t, url)
	secrets := append(w.gw.get().secrets, keycloakSecret, serviceToken, infraKey, rmqPassword, "PRIVATE KEY", token)
	for _, secret := range secrets {
		if strings.Contains(dump, secret) || strings.Contains(dump, hex.EncodeToString([]byte(secret))) {
			t.Errorf("the database holds the secret %.12s… in the clear", secret)
		}
	}
}
