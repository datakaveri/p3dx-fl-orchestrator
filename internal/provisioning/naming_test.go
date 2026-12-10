package provisioning

import (
	"regexp"
	"testing"
)

func TestVMName(t *testing.T) {
	for _, tc := range []struct{ sub, vmName, user, want string }{
		{"gov-1a2b3c4d-5e6f-7a8b-9c0d-112233445566", "ignored", "alice", "p3dx-fl-1a2b3c4d5e"},
		{"GOV-1A2B3C4D-5E6F", "", "alice", "p3dx-fl-gov1a2b3c4"}, // only a lowercase gov- prefix is the gov_layer one
		{"abc-de", "", "alice", "p3dx-fl-abcde"},
		{"", "My VM", "alice", "my-vm"},
		{"", "  ", "Alice.Smith", "alice-smith"},
		{"", "", "", "participant"},
		{"---", "My VM", "alice", "my-vm"}, // nothing usable in the submission id
	} {
		got := VMName(tc.sub, tc.vmName, tc.user)
		if got != tc.want {
			t.Errorf("VMName(%q, %q, %q) = %q, want %q", tc.sub, tc.vmName, tc.user, got, tc.want)
		}
		if !participantNameRe.MatchString(got) {
			t.Errorf("VMName(%q, ...) = %q fails terraform's participant_name validation", tc.sub, got)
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
