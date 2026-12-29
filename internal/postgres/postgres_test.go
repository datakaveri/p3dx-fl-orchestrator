package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gwtoken"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/infraclient"
	. "github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postgres"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/postgres/pgtest"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

var ctx = context.Background()

var key = bytes.Repeat([]byte{7}, 32)

func openDB(t *testing.T, url string) *DB {
	t.Helper()
	db, err := Open(ctx, url, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

// fill gives every exported field, however deep, a value that is not zero, so
// that a field a table does not keep fails the round trip.
func fill(v reflect.Value, name string, loc *time.Location) {
	if v.Type() == reflect.TypeOf(time.Time{}) {
		v.Set(reflect.ValueOf(time.Date(2030, 1, 2, 3, 4, 5, 6000, loc)))
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), name, loc)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() {
				fill(v.Field(i), f.Name, loc)
			}
		}
	case reflect.Slice:
		if v.Type() == reflect.TypeOf(json.RawMessage(nil)) || v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes([]byte(`{"b": 1, "a": "` + name + `"}`))
			return
		}
		v.Set(reflect.MakeSlice(v.Type(), 2, 2))
		for i := 0; i < 2; i++ {
			fill(v.Index(i), fmt.Sprintf("%s%d", name, i), loc)
		}
	case reflect.Map:
		v.Set(reflect.MakeMap(v.Type()))
		value := reflect.New(v.Type().Elem()).Elem()
		fill(value, name, time.UTC)
		v.SetMapIndex(reflect.ValueOf(name), value)
	case reflect.String:
		v.SetString("v-" + name)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int64:
		v.SetInt(int64(len(name)) + 1)
	case reflect.Float64:
		v.SetFloat(0.25)
	default:
		panic("no value for " + v.Type().String())
	}
}

func filled[T any](loc *time.Location) (v T) {
	fill(reflect.ValueOf(&v).Elem(), "x", loc)
	return v
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		t.Fatalf("%s did not round-trip:\n got %s\nwant %s", what, g, w)
	}
}

func TestEveryFieldRoundTrips(t *testing.T) {
	url := pgtest.New(t)
	db := openDB(t, url)

	job := filled[fljob.Job](time.UTC)
	if err := db.SaveJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	jobs, err := db.LoadJobs(ctx)
	if err != nil || len(jobs) != 1 {
		t.Fatal(jobs, err)
	}
	same(t, "job", jobs[0], job)
	// Replaced, with fewer providers and nothing optional.
	bare := fljob.Job{JobID: job.JobID, Seq: job.Seq, ValidUntil: job.ValidUntil, ReceivedAt: job.ReceivedAt}
	if err := db.SaveJob(ctx, bare); err != nil {
		t.Fatal(err)
	}
	jobs, _ = db.LoadJobs(ctx)
	same(t, "bare job", jobs[0], bare)

	run := filled[vmsession.Session](time.Local)
	if err := db.SaveRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	runs, err := db.LoadRuns(ctx)
	if err != nil || len(runs) != 1 {
		t.Fatal(runs, err)
	}
	same(t, "run", runs[0], run)
	if err := db.DeleteRun(ctx, run.Token); err != nil {
		t.Fatal(err)
	}
	if runs, _ := db.LoadRuns(ctx); len(runs) != 0 {
		t.Fatal("run not deleted")
	}

	rec := filled[teardown.Record](time.UTC)
	rec.Status, rec.CreatedAt, rec.UpdatedAt = teardown.RecordRunning, "2030-01-02T03:04:05Z", "2030-01-02T03:04:06Z"
	if err := db.SaveTeardown(ctx, rec); err != nil {
		t.Fatal(err)
	}
	got, err := db.LoadTeardown(ctx, rec.JobID)
	if err != nil {
		t.Fatal(err)
	}
	same(t, "teardown", *got, rec)
	left, err := db.UnfinishedTeardowns(ctx)
	if err != nil || len(left) != 1 {
		t.Fatal(left, err)
	}
	same(t, "unfinished teardown", *left[0], rec)
	if _, err := db.LoadTeardown(ctx, "job-none"); !errors.Is(err, teardown.ErrNotFound) {
		t.Fatal(err)
	}

	result := filled[floutput.Result](time.UTC)
	result.Size = int64(len(result.Model))
	if err := db.SaveResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	full, err := db.LoadResult(ctx, result.JobID, true)
	if err != nil {
		t.Fatal(err)
	}
	same(t, "result", *full, result)
	view, _ := db.LoadResult(ctx, result.JobID, false)
	if view.Model != nil {
		t.Fatal("the model was read for a view")
	}
	view.Model = result.Model
	same(t, "viewed result", *view, result)
	result.Summary = nil
	if err := db.SaveResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	if r, _ := db.LoadResult(ctx, result.JobID, false); r.Summary != nil {
		t.Fatal("summary not NULL")
	}

	if err := db.SaveServerAccess(ctx, "job-a", "10.0.0.1", []byte("key"), []byte("hosts")); err != nil {
		t.Fatal(err)
	}
	ip, k, kh, err := db.ServerAccess(ctx, "job-a")
	if err != nil || ip != "10.0.0.1" || string(k) != "key" || string(kh) != "hosts" {
		t.Fatal(ip, string(k), string(kh), err)
	}
	if err := db.DeleteServerAccess(ctx, "job-a"); err != nil {
		t.Fatal(err)
	}
	if _, k, _, err := db.ServerAccess(ctx, "job-a"); k != nil || err != nil {
		t.Fatal(k, err)
	}

	cert := filled[gatewayca.Record](time.UTC)
	if err := db.RecordCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	dump := pgtest.Dump(t, url)
	v := reflect.ValueOf(cert)
	for i := 0; i < v.NumField(); i++ {
		if s, ok := v.Field(i).Interface().(string); ok && !strings.Contains(dump, s) {
			t.Errorf("certificate record lacks %s", v.Type().Field(i).Name)
		}
	}
	if strings.Count(dump, "2030-01-02 03:04:05.000006") < 2 {
		t.Errorf("certificate times:\n%s", dump)
	}

	if err := db.AddServiceKey(ctx, "k", []byte("one"), []byte("cert")); err != nil {
		t.Fatal(err)
	}
	if err := db.AddServiceKey(ctx, "k", []byte("two"), nil); err != nil {
		t.Fatal(err)
	}
	if k, c, err := db.ServiceKey(ctx, "k"); string(k) != "one" || string(c) != "cert" || err != nil {
		t.Fatalf("a key was replaced: %q %q %v", k, c, err)
	}
}

// infra has one VM of the server's, which it deletes.
type infra struct{}

func (infra) Health(context.Context) (*infraclient.Health, error) { return &infraclient.Health{}, nil }
func (infra) ListDeployments(context.Context, string, string) ([]infraclient.Deployment, error) {
	return []infraclient.Deployment{{StateKey: "user", Role: "user", VMName: "vm"}}, nil
}
func (infra) Destroy(context.Context, string, string, string, bool) (string, error) {
	return "d-1", nil
}
func (infra) Wait(context.Context, string, func(infraclient.Event)) (*infraclient.Job, error) {
	return &infraclient.Job{State: infraclient.JobSucceeded}, nil
}

// stores are what a start of the service makes of the database.
type stores struct {
	jobs *fljob.Store
	runs *vmsession.Store
	td   *teardown.Manager
	ca   *gatewayca.CA
	keys *gwtoken.Signer
}

func start(t *testing.T, db *DB) stores {
	t.Helper()
	var s stores
	var err error
	if s.keys, err = gwtoken.LoadOrCreate(ctx, db, "http://orch"); err != nil {
		t.Fatal(err)
	}
	if s.ca, err = gatewayca.LoadOrCreate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if s.jobs, err = fljob.Open(ctx, db); err != nil {
		t.Fatal(err)
	}
	if s.runs, err = vmsession.NewPersistentStore(ctx, db, time.Hour); err != nil {
		t.Fatal(err)
	}
	s.td = teardown.New(teardown.Options{Database: db, Infra: infra{}, Jobs: s.jobs})
	return s
}

func TestRestart(t *testing.T) {
	url := pgtest.New(t)
	first := start(t, openDB(t, url))
	job := fljob.Job{JobID: "job-1", ContractID: "c-1", Consumer: fljob.Person{UserID: "u", Name: "carol"},
		Providers: []fljob.Provider{{UserID: "a", Name: "alice"}}, ValidUntil: time.Now().Add(time.Hour)}
	if err := first.jobs.Add(job); err != nil {
		t.Fatal(err)
	}
	if _, err := first.jobs.Update("job-1", func(j *fljob.Job) { j.Started, j.CleanupPending = true, true }); err != nil {
		t.Fatal(err)
	}
	run := first.runs.CreateRun(vmsession.RunInfo{Username: "carol", Role: "user", JobID: "job-1", VMName: "vm"})
	first.runs.AppendEvent(run, "Terraform init", "", "running", "")
	db := openDB(t, url)
	if err := db.SaveTeardown(ctx, teardown.Record{JobID: "job-1", Status: teardown.RecordRunning,
		CreatedAt: "2030-01-01T00:00:00Z", UpdatedAt: "2030-01-01T00:00:00Z",
		Parts: []*teardown.Part{{Role: "user", StateKey: "user", Status: teardown.StatusDeleting}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := floutput.Save(ctx, db, "job-1", &floutput.Source{Metrics: []byte(`{"rounds_total":2}`),
		Round: 2, File: "model_job-1_round_2.pt", Size: 5,
		Stream: func(w io.Writer) error { _, err := w.Write([]byte("MODEL")); return err }}); err != nil {
		t.Fatal(err)
	}

	again := start(t, db)
	if got, ok := again.jobs.Get("job-1"); !ok || !got.Started || !got.CleanupPending || got.Providers[0].Name != "alice" || got.Seq != 1 {
		t.Fatalf("job = %+v", got)
	}
	snap, ok := again.runs.Get(run)
	if !ok || snap.Status != "error" || snap.Events[len(snap.Events)-1].Message != "Orchestrator restarted" {
		t.Fatalf("panel = %+v", snap)
	}
	again.td.Resume()
	deadline := time.Now().Add(10 * time.Second)
	for {
		rec, err := again.td.Get("job-1")
		if err == nil && rec.Status == teardown.RecordDone && !again.td.Running("job-1") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("teardown not resumed: %+v %v", rec, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !bytes.Equal(again.ca.CAPEM(), first.ca.CAPEM()) {
		t.Fatal("the CA certificate changed")
	}
	if !reflect.DeepEqual(again.keys.JWKS(), first.keys.JWKS()) {
		t.Fatal("the signing key changed")
	}
	view, err := floutput.Load(ctx, db, "job-1")
	r, rerr := db.LoadResult(ctx, "job-1", true)
	if err != nil || rerr != nil || view.Status != "ready" || string(r.Model) != "MODEL" {
		t.Fatalf("result = %+v %v %v", view, err, rerr)
	}
}

func TestWrongEncryptionKey(t *testing.T) {
	url := pgtest.New(t)
	s := start(t, openDB(t, url))
	token := s.runs.CreateRun(vmsession.RunInfo{Username: "carol", Role: "user"})
	other, err := Open(ctx, url, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	before := pgtest.Dump(t, url)
	if _, err := gwtoken.LoadOrCreate(ctx, other, "x"); err == nil || !strings.Contains(err.Error(), "STATE_ENCRYPTION_KEY") {
		t.Fatalf("signing key: %v", err)
	}
	if _, err := gatewayca.LoadOrCreate(ctx, other); err == nil {
		t.Fatal("CA loaded with the wrong key")
	}
	if _, err := other.LoadRuns(ctx); err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("runs: %v", err)
	}
	if after := pgtest.Dump(t, url); after != before {
		t.Fatal("the database changed")
	}
	// A secret moved to another row does not open.
	pgtest.Exec(t, url, `UPDATE service_keys SET key = (SELECT key FROM service_keys WHERE name = 'gateway-ca')
		WHERE name = 'gateway-signing'`)
	if _, err := gwtoken.LoadOrCreate(ctx, openDB(t, url), "x"); err == nil {
		t.Fatal("a key moved between rows was accepted")
	}
}

func TestParseKey(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(key)
	if got, err := ParseKey(good + "\n"); err != nil || !bytes.Equal(got, key) {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString(key[:31]),
		base64.StdEncoding.EncodeToString(append(key, 1))} {
		if _, err := ParseKey(bad); err == nil || (bad != "" && strings.Contains(err.Error(), bad)) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

// proxy stands between the service and the database, and can go away.
type proxy struct {
	to   string
	addr string

	mu    sync.Mutex
	l     net.Listener
	conns []net.Conn
}

func newProxy(t *testing.T, dbURL string) (*proxy, string) {
	u, err := url.Parse(dbURL)
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{to: u.Host, addr: "127.0.0.1:0"}
	p.up(t)
	t.Cleanup(p.down)
	u.Host = p.addr
	return p, u.String()
}

func (p *proxy) up(t *testing.T) {
	l, err := net.Listen("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.l, p.addr = l, l.Addr().String()
	p.mu.Unlock()
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", p.to)
			if err != nil {
				in.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, in, out)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); out.Close() }()
			go func() { _, _ = io.Copy(in, out); in.Close() }()
		}
	}()
}

func (p *proxy) down() {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.l.Close()
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

func TestDatabaseAwayAndBack(t *testing.T) {
	direct := pgtest.New(t)
	p, through := newProxy(t, direct)
	s := start(t, openDB(t, through))
	job := fljob.Job{JobID: "job-1", ContractID: "c-1"}
	p.down()
	if err := s.jobs.Add(job); err == nil {
		t.Fatal("added without the database")
	}
	if _, ok := s.jobs.Get("job-1"); ok {
		t.Fatal("kept a job that was not saved")
	}
	p.up(t)
	if err := s.jobs.Add(job); err != nil {
		t.Fatalf("redelivered: %v", err)
	}
	run := s.runs.CreateRun(vmsession.RunInfo{Username: "carol", Role: "user", JobID: "job-1"})
	p.down()
	if _, err := s.jobs.Update("job-1", func(j *fljob.Job) { j.Started = true }); err == nil {
		t.Fatal("no error for an unsaved change")
	}
	s.runs.AppendEvent(run, "Azure access", "", "running", "while away")
	_, _ = s.jobs.Update("job-1", func(j *fljob.Job) { j.Message = "newest" })
	if got, _ := s.jobs.Get("job-1"); !got.Started || got.Message != "newest" {
		t.Fatalf("memory = %+v", got)
	}
	p.up(t)
	// The background tries get it through by themselves.
	check := openDB(t, direct)
	deadline := time.Now().Add(15 * time.Second)
	for {
		jobs, err := check.LoadJobs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		runs, err := check.LoadRuns(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(jobs) == 1 && jobs[0].Started && jobs[0].Message == "newest" && len(runs) == 1 && len(runs[0].Events) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never saved: %+v %+v", jobs, runs)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// An insert that committed although its answer was lost must not stop the
// redelivered message, or the next job, from being saved.
func TestAddAfterALostAnswer(t *testing.T) {
	db := openDB(t, pgtest.New(t))
	s := start(t, db)
	if err := db.SaveJob(ctx, fljob.Job{JobID: "job-1", Seq: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.jobs.Add(fljob.Job{JobID: "job-1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.jobs.Add(fljob.Job{JobID: "job-2"}); err != nil {
		t.Fatal(err)
	}
}

func TestNothingMakesASaveFailForEver(t *testing.T) {
	url := pgtest.New(t)
	db := openDB(t, url)
	const bad = "a\x00b\xff c\\u0000 \u00e9\xc3"
	job := filled[fljob.Job](time.UTC)
	job.Problem, job.Message, job.Purpose, job.InfraJobs = bad, bad, bad, []string{bad}
	job.Consumer.Name, job.Providers[0].Name = bad, bad
	job.TriedTokens = map[string]time.Time{bad: time.Now()}
	job.Output.Model = bad
	if err := db.SaveJob(ctx, job); err != nil {
		t.Fatal(err)
	}
	run := filled[vmsession.Session](time.UTC)
	run.Username, run.Events[0].Message, run.Events[1].Step = bad, bad, bad
	if err := db.SaveRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	rec := filled[teardown.Record](time.UTC)
	rec.Message, rec.Parts[0].Message, rec.Parts[0].Summary = bad, bad, []string{bad}
	if err := db.SaveTeardown(ctx, rec); err != nil {
		t.Fatal(err)
	}
	result := filled[floutput.Result](time.UTC)
	result.Metrics = []byte("{\"m\": \"a\\u0000b \\ud800 \xff\", \"n\": 1e400}")
	result.Summary = result.Metrics
	if err := db.SaveResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	cert := filled[gatewayca.Record](time.UTC)
	cert.ContractID = bad
	if err := db.RecordCertificate(ctx, cert); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveServerAccess(ctx, "job-a", bad, []byte(bad), []byte(bad)); err != nil {
		t.Fatal(err)
	}
	jobs, err := db.LoadJobs(ctx)
	// A literal backslash-u0000 is ordinary text and stays.
	const want = "ab\ufffd c\\u0000 \u00e9\ufffd"
	if err != nil || jobs[0].Message != want || jobs[0].InfraJobs[0] != want || jobs[0].Providers[0].Name != want {
		t.Fatalf("%q %v", jobs[0].Message, err)
	}
	runs, err := db.LoadRuns(ctx)
	if err != nil || runs[0].Events[0].Message != want || runs[0].Events[1].Step != want {
		t.Fatalf("%+v %v", runs, err)
	}
}

func TestModelTooLarge(t *testing.T) {
	url := pgtest.New(t)
	db := openDB(t, url)
	err := db.SaveResult(ctx, floutput.Result{JobID: "job-1", Model: make([]byte, floutput.MaxModelBytes+1), Metrics: []byte("{}")})
	if err == nil || !strings.Contains(err.Error(), "over the limit of 256 MB") {
		t.Fatal(err)
	}
	// The largest goes through; its parts are in order, and a smaller one
	// saved over it leaves none of them behind.
	model := bytes.Repeat([]byte("model weights, "), floutput.MaxModelBytes/15+1)[:floutput.MaxModelBytes]
	if err := db.SaveResult(ctx, floutput.Result{JobID: "job-1", Model: model, Size: int64(len(model)), Metrics: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	r, err := db.LoadResult(ctx, "job-1", true)
	if err != nil || !bytes.Equal(r.Model, model) {
		t.Fatal(err)
	}
	if err := db.SaveResult(ctx, floutput.Result{JobID: "job-1", Model: model[:5], Size: 5, Metrics: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	pgtest.Exec(t, url, `DO $$ BEGIN ASSERT (SELECT count(*) FROM job_result_parts) = 1, 'old parts left'; END $$`)
	if r, err = db.LoadResult(ctx, "job-1", true); err != nil || string(r.Model) != "model" {
		t.Fatal(err)
	}
}

func TestNoSecretInClearText(t *testing.T) {
	url := pgtest.New(t)
	db := openDB(t, url)
	s := start(t, db)
	token := s.runs.CreateRun(vmsession.RunInfo{Username: "carol", Role: "user"})
	ssh := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0LXNzaC1rZXk\n")
	if err := db.SaveServerAccess(ctx, "job-1", "10.0.0.1", ssh, []byte("host key")); err != nil {
		t.Fatal(err)
	}
	signing, _, _ := db.ServiceKey(ctx, "gateway-signing")
	ca, _, _ := db.ServiceKey(ctx, "gateway-ca")
	dump := pgtest.Dump(t, url)
	for name, secret := range map[string][]byte{"run token": []byte(token), "SSH key": ssh,
		"PEM header": []byte("PRIVATE KEY"), "signing key": signing, "CA key": ca} {
		if len(secret) == 0 {
			t.Fatalf("no %s to look for", name)
		}
		if strings.Contains(dump, string(secret)) || strings.Contains(dump, hex.EncodeToString(secret)) {
			t.Errorf("the database holds the %s in the clear", name)
		}
	}
}

func TestOtherServicesDatabaseIsRefused(t *testing.T) {
	url := pgtest.New(t)
	pgtest.Exec(t, url, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TIMESTAMP)`)
	pgtest.Exec(t, url, `INSERT INTO schema_migrations VALUES (1, '0001_draft_contracts.sql', now())`)
	if _, err := Open(ctx, url, key); err == nil || !strings.Contains(err.Error(), "another service") {
		t.Fatal(err)
	}
}

func TestMigratedOnceAndTogether(t *testing.T) {
	url := pgtest.New(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			db, err := Open(ctx, url, key)
			if err != nil {
				t.Error(err)
				return
			}
			db.Close()
		}()
	}
	wg.Wait()
}

func TestPasswordIsNotInErrors(t *testing.T) {
	const password = "PASSWORD-must-not-leak"
	for _, address := range []string{
		"postgres://u:" + password + "@127.0.0.1:1/db", "postgres://u:" + password + "@no.such.host.invalid/db",
		"postgres://u:" + password + "@host:notaport/db", "host=x port=nope password=" + password, "postgres://u:" + password + "%zz@h/db",
	} {
		_, err := Open(ctx, address, key)
		_, lockErr := AcquireLock(ctx, address, 0, func(error) {})
		for _, e := range []error{err, lockErr} {
			if e == nil || strings.Contains(e.Error(), password) {
				t.Errorf("error for a bad address: %v", e)
			}
		}
	}
}

func TestInstanceLock(t *testing.T) {
	SetLockCheck(100 * time.Millisecond)
	url := pgtest.New(t)
	lost := make(chan error, 2)
	// Pool settings in the address are not the lock connection's business.
	first, err := AcquireLock(ctx, url+"&pool_max_conns=3", time.Second, func(e error) { lost <- e })
	if err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		l, err := AcquireLock(ctx, url, 300*time.Millisecond, func(error) {})
		if err == nil {
			l.Release()
			t.Fatal("a second instance got the lock")
		}
		if !strings.Contains(err.Error(), "another instance") {
			t.Fatal(err)
		}
	}
	refused()
	// The connection drops: the lock is taken again.
	const kill = `SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`
	pgtest.Exec(t, url, kill)
	time.Sleep(time.Second)
	refused()
	select {
	case e := <-lost:
		t.Fatal(e)
	default:
	}
	// An instance waiting for one that goes away gets it.
	got := make(chan *Lock)
	go func() {
		l, err := AcquireLock(ctx, url, 10*time.Second, func(error) {})
		if err != nil {
			t.Error(err)
		}
		got <- l
	}()
	time.Sleep(200 * time.Millisecond)
	first.Release()
	second := <-got
	if second != nil {
		second.Release()
	}
}

// Another process takes the lock while our connection is down: we are told.
func TestInstanceLockLostToAnother(t *testing.T) {
	SetLockCheck(100 * time.Millisecond)
	direct := pgtest.New(t)
	p, through := newProxy(t, direct)
	lost := make(chan error, 1)
	first, err := AcquireLock(ctx, through, time.Second, func(e error) { lost <- e })
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	p.down()
	second, err := AcquireLock(ctx, direct, 10*time.Second, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	p.up(t)
	select {
	case <-lost:
	case <-time.After(20 * time.Second):
		t.Fatal("not told that another instance holds the lock")
	}
}
