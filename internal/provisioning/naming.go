package provisioning

import (
	"regexp"
	"strings"
)

// Workload is the infra manager workload FL VMs are created under.
const Workload = "fl"

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)
var trimDashRe = regexp.MustCompile(`^-+|-+$`)

// VMName is the name a job's VMs get: p3dx-fl-<last 10 chars of the job id,
// dashes dropped>, so a VM in anyone's Azure portal is traceable to its FL
// session. A job id ("job-<millis>-<random>") is told apart by its end: its
// first 10 characters are the same for every job within ~17 minutes.
func VMName(jobID string) string {
	id := slugRe.ReplaceAllString(strings.ToLower(jobID), "") // drops the dashes (and anything else non-alphanumeric)
	if len(id) > 10 {
		id = id[len(id)-10:]
	}
	return "p3dx-fl-" + id
}

// InstanceKey tells apart the VMs of runs that share a VM name: each
// provider of one job gets their own, the server VM ("user" role)
// none. At most 16 chars, matching terraform's instance_key validation.
// Teardown maps a provider's state key back to their username with it.
func InstanceKey(role, username string) string {
	if role != "data-provider" {
		return ""
	}
	key := slugify(username)
	if len(key) > 16 {
		key = trimDashRe.ReplaceAllString(key[:16], "")
	}
	return key
}

// StateKey is the deployment key of one run under its VM name: the role,
// plus "-<instance key>" for a data provider (the infra manager derives the
// same value from role and instanceKey).
func StateKey(role, username string) string {
	if k := InstanceKey(role, username); k != "" {
		return role + "-" + k
	}
	return role
}

func slugify(name string) string {
	slug := strings.ToLower(strings.TrimSpace(name))
	slug = slugRe.ReplaceAllString(slug, "-")
	slug = trimDashRe.ReplaceAllString(slug, "")
	if len(slug) > 22 {
		// re-trim: a cut can end on a dash, which participant_name rejects
		slug = trimDashRe.ReplaceAllString(slug[:22], "")
	}
	if slug == "" {
		return "participant"
	}
	return slug
}
