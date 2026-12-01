package flauto

// SetSessionEndHook sets what runs once a session is over (see
// Manager.onSessionEnd); nil disables it. Set before sessions start.
func (m *Manager) SetSessionEndHook(f func(submissionID string)) { m.onSessionEnd = f }

// sessionEnded runs the session-end hook in its own goroutine.
func (m *Manager) sessionEnded(submissionID string) {
	if f := m.onSessionEnd; f != nil {
		go f(submissionID)
	}
}
