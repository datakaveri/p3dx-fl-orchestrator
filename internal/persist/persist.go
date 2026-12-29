// Package persist keeps a record's saving going when the database is away:
// memory stays the truth, and the newest state is saved again until it works.
package persist

import (
	"context"
	"log"
	"maps"
	"sync"
	"time"
)

// Saver saves records, one write at a time per record. Its zero value is ready.
type Saver struct {
	mu       sync.Mutex
	locks    map[string]*sync.Mutex
	failed   map[string]func() error
	retrying bool
}

// retryEvery is how often failed saves are tried again.
const retryEvery = time.Second

// Save writes the record named key. write must take the record's state at the
// moment it runs: writes of one record never overlap, so an older state can
// not land on a newer one. A write that fails is run again in the background
// until it, or a later one of the same record, succeeds.
func (s *Saver) Save(key string, write func() error) error {
	l := s.lock(key)
	l.Lock()
	defer l.Unlock()
	return s.run(key, write)
}

func (s *Saver) lock(key string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locks == nil {
		s.locks, s.failed = map[string]*sync.Mutex{}, map[string]func() error{}
	}
	if s.locks[key] == nil {
		s.locks[key] = &sync.Mutex{}
	}
	return s.locks[key]
}

// run writes once; the caller holds the record's lock.
func (s *Saver) run(key string, write func() error) error {
	err := write()
	s.mu.Lock()
	defer s.mu.Unlock()
	_, was := s.failed[key]
	if err == nil {
		if was {
			delete(s.failed, key)
			log.Printf("[database] %s: saved", key)
		}
		return nil
	}
	if !was {
		log.Printf("[database] %s: could not save, will keep trying: %v", key, err)
	}
	s.failed[key] = write
	if !s.retrying {
		s.retrying = true
		go s.retry()
	}
	return err
}

func (s *Saver) retry() {
	for {
		time.Sleep(retryEvery)
		s.mu.Lock()
		if len(s.failed) == 0 {
			s.retrying = false
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		s.again()
	}
}

// again tries every failed record once.
func (s *Saver) again() {
	s.mu.Lock()
	keys := maps.Clone(s.failed)
	s.mu.Unlock()
	for key := range keys {
		l := s.lock(key)
		l.Lock()
		s.mu.Lock()
		write := s.failed[key] // gone: a later save got through
		s.mu.Unlock()
		if write != nil {
			_ = s.run(key, write)
		}
		l.Unlock()
	}
}

// Flush tries what is still unsaved until it is saved or ctx ends, and
// returns how many records are left.
func (s *Saver) Flush(ctx context.Context) int {
	for {
		s.mu.Lock()
		left := len(s.failed)
		s.mu.Unlock()
		if left == 0 || ctx.Err() != nil {
			return left
		}
		s.again()
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}
