package teardown

import (
	"fmt"
	"strings"

	"github.com/s4r4v4n04/p3dx-fl-orchestrator/internal/vmsession"
)

// Panels is where the provisioning panels' events go (*vmsession.Store).
// The panels show the teardown as a "Cleanup" phase after the output:
//
//   - the server run's panel (owner/operator): one "Cleanup: server VM" /
//     "Cleanup: <username>'s VM" step per VM, then a "Cleanup" summary;
//   - each provider's run panel: only their own VM, as "Cleanup: your VM",
//     then a "Cleanup" summary for it.
//
// Runs are found in the (persistent) store by submission; a submission
// with no runs there gets no panel events.
type Panels interface {
	SubmissionRuns(submissionID string) []vmsession.RunRef
	AppendEvent(token, step, command, status, message string) bool
}

// PartStep is the server panel's step for one part.
func PartStep(p *Part) string {
	if p.Role == "user" {
		return "Cleanup: server VM"
	}
	return "Cleanup: " + orDefault(p.Username, "unknown provider") + "'s VM"
}

// ProviderStep is a provider panel's step for their own VM.
const ProviderStep = "Cleanup: your VM"

// SummaryStep is the final step on every panel.
const SummaryStep = "Cleanup"

func (m *Manager) runs(sub string) []vmsession.RunRef {
	if m.o.Panels == nil {
		return nil
	}
	return m.o.Panels.SubmissionRuns(sub)
}

// panelPart reports one part on the server panel and on its provider's.
func (m *Manager) panelPart(sub string, p *Part, status, msg string) {
	m.progress(fmt.Sprintf("%s: %s — %s", PartStep(p), status, msg))
	for _, r := range m.runs(sub) {
		switch {
		case r.Role == "user":
			m.o.Panels.AppendEvent(r.Token, PartStep(p), "", status, msg)
		case p.Role == "data-provider" && strings.EqualFold(r.Username, p.Username):
			m.o.Panels.AppendEvent(r.Token, ProviderStep, "", status, msg)
		}
	}
}

// panelSummary closes the phase: the session summary on the server panel,
// and for each provider whose part ran in this pass (parts), their own
// outcome on their panel. parts nil: every provider panel gets msg.
func (m *Manager) panelSummary(sub, status, msg string, parts []*Part) {
	for _, r := range m.runs(sub) {
		if r.Role == "user" {
			m.o.Panels.AppendEvent(r.Token, SummaryStep, "", status, msg)
			continue
		}
		if parts == nil {
			m.o.Panels.AppendEvent(r.Token, SummaryStep, "", status, msg)
			continue
		}
		for _, p := range parts {
			if p.Role != "data-provider" || !strings.EqualFold(r.Username, p.Username) {
				continue
			}
			m.mu.Lock()
			st, reason := p.Status, p.Message
			m.mu.Unlock()
			switch st {
			case StatusDeleted:
				m.o.Panels.AppendEvent(r.Token, SummaryStep, "", "done", "Your VM was deleted")
			case StatusNeedsToken:
				m.o.Panels.AppendEvent(r.Token, SummaryStep, "", "error", "Your VM is not deleted yet — paste a fresh Azure token")
			default:
				if m.PlainReasons {
					m.o.Panels.AppendEvent(r.Token, SummaryStep, "", "error", "Your VM is not deleted yet. The platform keeps trying by itself.")
					continue
				}
				m.o.Panels.AppendEvent(r.Token, SummaryStep, "", "error", "Your VM could not be deleted: "+reason)
			}
		}
	}
}

func allDeletedMessage(n int) string {
	switch n {
	case 0:
		return "No VMs to delete"
	case 1:
		return "The VM was deleted"
	}
	return fmt.Sprintf("All %d VMs deleted", n)
}

func inGroup(group string) string {
	if group == "" {
		return ""
	}
	return " in " + group
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
