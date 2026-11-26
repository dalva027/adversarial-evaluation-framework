package types

import (
	"github.com/datadog/hyperloglog"
)

type IPInfo struct {
	Address        IPAddress
	Released       Duration
	ReleasedBenign Duration
	Owners         *hyperloglog.HyperLogLog
	Configurations map[TenantId]Duration
	Owner          TenantId
	AllocatedAt    Duration
}

// HasConfig reports whether, at time t, this IP still carries latent
// configuration left by some tenant OTHER than tenantId.
//
// A configuration entry is live only while t is before its expiration time;
// entries that have expired are pruned as they are encountered and never
// counted. The loop runs to completion so every expired entry is pruned in a
// single pass (deleting the current key during a range is safe in Go), rather
// than stopping at the first live match.
//
// NOTE: a previous version returned true for an expired other-tenant entry
// (it deleted the entry but fell through to the `return true` on the next
// line). That counted stale configuration as a live hit and inflated the
// latent-configuration metrics (simulator TotalConf/WindowConf and the
// adversary's hasLatentConf). This version skips expired entries via the
// explicit `continue`.
func (i *IPInfo) HasConfig(t Duration, tenantId TenantId) bool {
	found := false
	for other, expiration := range i.Configurations {
		if expiration <= t {
			delete(i.Configurations, other)
			continue
		}
		if other != tenantId {
			found = true
		}
	}
	return found
}

func (i *IPInfo) UniqueOwners() int {
	return int(i.Owners.Count())
}
