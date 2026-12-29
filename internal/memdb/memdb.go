// Package memdb is the orchestrator's database kept in memory, for tests. What
// goes in and comes out is copied, as with a real one.
package memdb

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"sync"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/fljob"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/floutput"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/gatewayca"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/teardown"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// ErrDown is what every call answers while SetDown is on.
var ErrDown = errors.New("the database is away")

// Key is a stored service key.
type Key struct{ Key, Certificate []byte }

// Access is a stored server VM access.
type Access struct {
	IP              string
	Key, KnownHosts []byte
}

// DB holds the tables; look at them, or change them, through Do.
type DB struct {
	mu           sync.Mutex
	down         bool
	jobSavesFail bool
	// RefusedResults counts down: that many results are refused first.
	RefusedResults int
	// RefusedCertificates does the same for certificates.
	RefusedCertificates int

	Jobs         map[string]fljob.Job
	Runs         map[string]vmsession.Session // by token
	Teardowns    map[string]teardown.Record
	Certificates []gatewayca.Record
	Accesses     map[string]Access
	Results      map[string]floutput.Result
	Keys         map[string]Key
}

// New returns an empty database.
func New() *DB {
	return &DB{Jobs: map[string]fljob.Job{}, Runs: map[string]vmsession.Session{}, Teardowns: map[string]teardown.Record{},
		Accesses: map[string]Access{}, Results: map[string]floutput.Result{}, Keys: map[string]Key{}}
}

// Do runs f with the tables to itself.
func (d *DB) Do(f func(*DB)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
}

// SetDown makes every call fail, or work again.
func (d *DB) SetDown(down bool) { d.Do(func(d *DB) { d.down = down }) }

// FailJobSaves makes only the saving of jobs fail, or work again.
func (d *DB) FailJobSaves(fail bool) { d.Do(func(d *DB) { d.jobSavesFail = fail }) }

func (d *DB) call(f func()) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return ErrDown
	}
	f()
	return nil
}

func copyOf[T any](v T) (out T) {
	b, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		panic(err)
	}
	return out
}

func (d *DB) LoadJobs(context.Context) (out []fljob.Job, err error) {
	err = d.call(func() {
		for _, j := range d.Jobs {
			out = append(out, copyOf(j))
		}
		sort.Slice(out, func(a, b int) bool { return out[a].Seq < out[b].Seq })
	})
	return out, err
}

func (d *DB) SaveJob(_ context.Context, j fljob.Job) error {
	var failed error
	err := d.call(func() {
		if d.jobSavesFail {
			failed = ErrDown
			return
		}
		d.Jobs[j.JobID] = copyOf(j)
	})
	return errors.Join(err, failed)
}

func (d *DB) LoadRuns(context.Context) (out []vmsession.Session, err error) {
	err = d.call(func() {
		for _, r := range d.Runs {
			out = append(out, copyOf(r))
		}
	})
	return out, err
}

func (d *DB) SaveRun(_ context.Context, r vmsession.Session) error {
	return d.call(func() { d.Runs[r.Token] = copyOf(r) })
}

func (d *DB) DeleteRun(_ context.Context, token string) error {
	return d.call(func() { delete(d.Runs, token) })
}

func (d *DB) LoadTeardown(_ context.Context, jobID string) (out *teardown.Record, err error) {
	err = d.call(func() {
		if r, ok := d.Teardowns[jobID]; ok {
			c := copyOf(r)
			out = &c
		}
	})
	if err == nil && out == nil {
		err = teardown.ErrNotFound
	}
	return out, err
}

func (d *DB) SaveTeardown(_ context.Context, r teardown.Record) error {
	return d.call(func() { d.Teardowns[r.JobID] = copyOf(r) })
}

func (d *DB) UnfinishedTeardowns(context.Context) (out []*teardown.Record, err error) {
	err = d.call(func() {
		for _, r := range d.Teardowns {
			if r.Status == teardown.RecordRunning || r.Status == teardown.RecordIncomplete {
				c := copyOf(r)
				out = append(out, &c)
			}
		}
		sort.Slice(out, func(a, b int) bool { return out[a].JobID < out[b].JobID })
	})
	return out, err
}

func (d *DB) SaveServerAccess(_ context.Context, jobID, ip string, key, knownHosts []byte) error {
	return d.call(func() { d.Accesses[jobID] = Access{ip, slices.Clone(key), slices.Clone(knownHosts)} })
}

func (d *DB) ServerAccess(_ context.Context, jobID string) (ip string, key, knownHosts []byte, err error) {
	err = d.call(func() {
		a := d.Accesses[jobID]
		ip, key, knownHosts = a.IP, slices.Clone(a.Key), slices.Clone(a.KnownHosts)
	})
	return ip, key, knownHosts, err
}

func (d *DB) DeleteServerAccess(_ context.Context, jobID string) error {
	return d.call(func() { delete(d.Accesses, jobID) })
}

func (d *DB) RecordCertificate(_ context.Context, r gatewayca.Record) error {
	refused := false
	err := d.call(func() {
		if d.RefusedCertificates > 0 {
			d.RefusedCertificates--
			refused = true
			return
		}
		d.Certificates = append(d.Certificates, r)
	})
	if refused {
		return ErrDown
	}
	return err
}

func (d *DB) SaveResult(_ context.Context, r floutput.Result) error {
	refused := false
	err := d.call(func() {
		if d.RefusedResults > 0 {
			d.RefusedResults--
			refused = true
			return
		}
		r.Model, r.Metrics, r.Summary = slices.Clone(r.Model), slices.Clone(r.Metrics), slices.Clone(r.Summary)
		d.Results[r.JobID] = r
	})
	if refused {
		return ErrDown
	}
	return err
}

func (d *DB) LoadResult(_ context.Context, jobID string, withModel bool) (out *floutput.Result, err error) {
	err = d.call(func() {
		if r, ok := d.Results[jobID]; ok {
			if !withModel {
				r.Model = nil
			}
			out = &r
		}
	})
	return out, err
}

func (d *DB) ServiceKey(_ context.Context, name string) (key, certificate []byte, err error) {
	err = d.call(func() {
		k := d.Keys[name]
		key, certificate = slices.Clone(k.Key), slices.Clone(k.Certificate)
	})
	return key, certificate, err
}

func (d *DB) AddServiceKey(_ context.Context, name string, key, certificate []byte) error {
	return d.call(func() {
		if _, ok := d.Keys[name]; !ok {
			d.Keys[name] = Key{slices.Clone(key), slices.Clone(certificate)}
		}
	})
}
