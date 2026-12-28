package provisioning

import (
	"regexp"
	"strings"
)

// Workload is the infra manager workload FL VMs are created under.
const Workload = "fl"

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)
var trimDashRe = regexp.MustCompile(`^-+|-+$`)

// VMName is the name a run's VM gets. A submission's VMs are all named
// p3dx-fl-<first 10 chars of the submission id, minus "gov-" and dashes> so
// a VM in anyone's Azure portal is traceable to its FL session; the
// client-chosen vmName is ignored then. A job id ("job-<millis>-<random>")
// uses its last 10 characters instead: its first 10 are the same for every
// job within ~17 minutes. Without a submission it falls back to
// slugify(vmName), else the username.
func VMName(submissionID, vmName, username string) string {
	if submissionID != "" {
		id := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(submissionID), "gov-"))
		isJob := strings.HasPrefix(id, "job-")
		id = slugRe.ReplaceAllString(id, "") // drops the dashes (and anything else non-alphanumeric)
		if len(id) > 10 {
			if isJob {
				id = id[len(id)-10:]
			} else {
				id = id[:10]
			}
		}
		if id != "" {
			return "p3dx-fl-" + id
		}
	}
	if strings.TrimSpace(vmName) != "" {
		return slugify(vmName)
	}
	return slugify(username)
}

// InstanceKey tells apart the VMs of runs that share a VM name: each
// provider of one submission gets their own, the server VM ("user" role)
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
