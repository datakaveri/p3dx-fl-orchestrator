package provisioning

import (
	"regexp"
	"testing"
)

func TestVMName(t *testing.T) {
	for _, tc := range []struct{ job, want string }{
		{"job-1760000000000-abc123def", "p3dx-fl-0abc123def"},
		{"JOB-1760000000000-ABC123DEF", "p3dx-fl-0abc123def"},
		{"job-a", "p3dx-fl-joba"},
	} {
		got := VMName(tc.job)
		if got != tc.want {
			t.Errorf("VMName(%q) = %q, want %q", tc.job, got, tc.want)
		}
		if !participantNameRe.MatchString(got) {
			t.Errorf("VMName(%q) = %q fails terraform's participant_name validation", tc.job, got)
		}
	}
}

// participantNameRe is the infra manager's name validation.
var participantNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?$`)

func TestInstanceKeyAndStateKey(t *testing.T) {
	for _, tc := range []struct{ role, user, key, state string }{
		{"user", "operator", "", "user"},
		{"data-provider", "Bob", "bob", "data-provider-bob"},
		{"data-provider", "provider.with.a-long-name", "provider-with-a", "data-provider-provider-with-a"}, // cut at 16, trailing dash trimmed
		{"data-provider", "", "participant", "data-provider-participant"},
	} {
		if got := InstanceKey(tc.role, tc.user); got != tc.key {
			t.Errorf("InstanceKey(%q, %q) = %q, want %q", tc.role, tc.user, got, tc.key)
		}
		if got := StateKey(tc.role, tc.user); got != tc.state {
			t.Errorf("StateKey(%q, %q) = %q, want %q", tc.role, tc.user, got, tc.state)
		}
		if !regexp.MustCompile(`^[a-z0-9-]{0,16}$`).MatchString(InstanceKey(tc.role, tc.user)) {
			t.Errorf("InstanceKey(%q, %q) fails the instance_key validation", tc.role, tc.user)
		}
	}
}
