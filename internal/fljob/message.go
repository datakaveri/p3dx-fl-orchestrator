// Package fljob is an FL job taken from the queue (queue mode): reading the
// message gov_layer sends, keeping the job on disk, and answering from that
// saved job what the rest of the service asks gov_layer in the other mode.
package fljob

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/flauto"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/govclient"
	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/provisioning"
)

// ErrUnreadable: the message cannot be turned into a job at all. It is
// rejected (to the dead-letter queue) rather than reported.
var ErrUnreadable = errors.New("unreadable job message")

var (
	jobIDRe = regexp.MustCompile(`^job-[A-Za-z0-9-]{1,80}$`)
	idRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
)

// Roles of the contract's parties.
type message struct {
	Contract *struct {
		ContractID   string `json:"contractId"`
		JobID        string `json:"jobId"`
		ContractHash string `json:"contractHash"`
		Technique    string `json:"technique"`
		Purpose      string `json:"purpose"`
		Validity     struct {
			ValidUntil time.Time `json:"validUntil"`
		} `json:"validity"`
		Parties struct {
			Consumer      partyList `json:"consumer"`
			Provider      partyList `json:"provider"`
			InfraProvider partyList `json:"infra_provider"`
		} `json:"parties"`
	} `json:"contract"`
}

// party is one entry of the contract's JSON: its settings are fields of the
// entry, except the job's settings, which are the consumer's "config".
type party struct {
	UserID      string         `json:"userId"`
	Name        string         `json:"name"`
	ForProvider string         `json:"forProvider"`
	Config      map[string]any `json:"config"`
}

// partyList reads a role: gov_layer writes the consumer as one object and
// every other role as a list.
type partyList []party

func (l *partyList) UnmarshalJSON(b []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		var p party
		if err := json.Unmarshal(b, &p); err != nil {
			return err
		}
		*l = partyList{p}
		return nil
	}
	return json.Unmarshal(b, (*[]party)(l))
}

// Parse reads a queue message. An error wraps ErrUnreadable; a readable
// message about a contract that cannot be run yields a Job with Problem set.
func Parse(body []byte, messageID string, now time.Time) (*Job, error) {
	var m message
	if err := json.Unmarshal(body, &m); err != nil {
		// The decoder's error can quote the body: keep it out of the log.
		return nil, fmt.Errorf("%w: not the expected JSON", ErrUnreadable)
	}
	c := m.Contract
	switch {
	case c == nil:
		return nil, fmt.Errorf("%w: no contract", ErrUnreadable)
	case !jobIDRe.MatchString(c.JobID):
		return nil, fmt.Errorf("%w: no usable jobId", ErrUnreadable)
	case messageID != "" && messageID != c.JobID:
		return nil, fmt.Errorf("%w: the message id is not the jobId %s", ErrUnreadable, c.JobID)
	case !idRe.MatchString(c.ContractID):
		return nil, fmt.Errorf("%w: job %s has no usable contractId", ErrUnreadable, c.JobID)
	}
	j := &Job{
		JobID: c.JobID, ContractID: c.ContractID, ContractHash: c.ContractHash, Purpose: c.Purpose,
		ValidUntil: c.Validity.ValidUntil, ReceivedAt: now.UTC(),
	}
	problem := func(format string, args ...any) {
		if j.Problem == "" {
			j.Problem = fmt.Sprintf(format, args...)
		}
	}

	// The parties first: whoever they are gets to see why a job was refused.
	if consumers := c.Parties.Consumer; len(consumers) == 1 && consumers[0].UserID != "" && consumers[0].Name != "" {
		j.Consumer = Person{UserID: consumers[0].UserID, Name: consumers[0].Name}
	} else {
		problem("The contract does not say who the consumer is.")
	}
	seen := map[string]bool{} // a provider is listed once for each dataset
	keys := map[string]string{}
	for _, p := range c.Parties.Provider {
		if p.UserID == "" || p.Name == "" {
			problem("The contract has a data provider without a name.")
			continue
		}
		if seen[p.UserID] {
			continue
		}
		seen[p.UserID] = true
		key := provisioning.InstanceKey("data-provider", p.Name)
		if other, clash := keys[key]; clash {
			problem("The data providers %s and %s have names too alike to tell their machines apart.", other, p.Name)
			continue
		}
		keys[key] = p.Name
		j.Providers = append(j.Providers, Provider{UserID: p.UserID, Name: p.Name})
	}

	if c.Technique != "FL" {
		problem("This contract is not for federated learning.")
	}
	if !now.Before(j.ValidUntil) {
		problem("The contract has ended. Please create a new one.")
	}
	if len(j.Providers) == 0 {
		problem("The contract has no data provider.")
	}

	// Each provider brings their own machine.
	ownMachine := map[string]bool{}
	separate := ""
	for _, p := range c.Parties.InfraProvider {
		if !seen[p.UserID] || (p.ForProvider != "" && p.ForProvider != p.UserID) {
			separate = p.Name
			continue
		}
		ownMachine[p.UserID] = true
	}
	for _, p := range j.Providers {
		if !ownMachine[p.UserID] {
			problem("Each data provider must also provide their own machine, and this contract does not do that for %s.", p.Name)
		}
	}
	if separate != "" {
		problem("Each data provider must also provide their own machine. This contract names %s as a separate machine provider.", separate)
	}

	if len(c.Parties.Consumer) == 1 {
		settings, ok := settingsFrom(c.Parties.Consumer[0].Config)
		if !ok || flauto.CheckFLConfig(&settings) != nil {
			problem("The training settings are not valid (rounds 1 to 100, local epochs 1 to 5, " +
				"learning rate above 0 and at most 1, batch size 1 to 1024). Please create a new contract.")
		}
		j.Settings = settings
	}
	j.Problem = strings.TrimSpace(j.Problem)
	return j, nil
}

func settingsFrom(config map[string]any) (govclient.FLRunConfig, bool) {
	ok := true
	number := func(key string) float64 {
		n, isNumber := config[key].(float64)
		ok = ok && isNumber
		return n
	}
	whole := func(key string) int {
		n := number(key)
		if n != math.Trunc(n) || math.Abs(n) > 1e9 {
			ok = false
			return 0
		}
		return int(n)
	}
	s := govclient.FLRunConfig{
		NumRounds:    whole("numRounds"),
		LocalEpochs:  whole("localEpochs"),
		LearningRate: number("learningRate"),
		BatchSize:    whole("batchSize"),
	}
	return s, ok
}
