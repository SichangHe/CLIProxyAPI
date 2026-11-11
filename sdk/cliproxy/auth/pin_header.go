// (authored by agents) quota_drain_order 2026-11-11
// A client may pin its requests to one account with the request header
// X-CPA-Pin-Account: <auth file name | auth id | auth index | account email>.
// Pinned requests never fall back to another account: when the pinned account
// is out of quota or unknown, the request fails.
package auth

import (
	"path/filepath"
	"strings"
	"sync/atomic"
)

// PinAccountHeader is the request header that pins a request to one account.
const PinAccountHeader = "X-CPA-Pin-Account"

// pinUnresolved never matches an auth ID, so an unknown pin fails closed.
const pinUnresolved = "\x00unresolved-pin:"

var pinManager atomic.Pointer[Manager]

// ResolvePinnedAccount maps a pin header value to an auth ID.
func ResolvePinnedAccount(value string) string {
	value = strings.TrimSpace(value)
	m := pinManager.Load()
	if value == "" || m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	byEmail := ""
	emailHits := 0
	for id, a := range m.auths {
		if a == nil {
			continue
		}
		if id == value || a.Index == value || filepath.Base(a.FileName) == value || strings.TrimSuffix(filepath.Base(a.FileName), ".json") == value {
			return id
		}
		if email, _ := a.Metadata["email"].(string); email != "" && strings.EqualFold(email, value) {
			byEmail = id
			emailHits++
		}
	}
	if emailHits == 1 {
		return byEmail
	}
	return pinUnresolved + value
}
