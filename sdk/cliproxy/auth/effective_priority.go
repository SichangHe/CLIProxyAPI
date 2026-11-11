// (authored by agents) quota_drain_order 2026-11-10
// Effective priority = the configured "priority" + a quota bonus.
// The bonus comes from the local quota cache (quota-cache, 127.0.0.1:18319/eff),
// keyed by auth index; see that service for the formula. The configured
// priority is never rewritten. When bonuses change, the scheduler is rebuilt.
package auth

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const effectivePriorityURL = "http://127.0.0.1:18319/eff"

var (
	quotaBonus     atomic.Pointer[map[string]int]
	effectiveStart sync.Once
)

func quotaBonusFor(auth *Auth) int {
	m := quotaBonus.Load()
	if m == nil || auth == nil || auth.Index == "" {
		return 0
	}
	return (*m)[auth.Index]
}

func (m *Manager) startEffectivePriority(ctx context.Context) {
	effectiveStart.Do(func() {
		go func() {
			client := &http.Client{Timeout: 10 * time.Second}
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				m.pollQuotaBonus(client)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		}()
	})
}

func (m *Manager) pollQuotaBonus(client *http.Client) {
	resp, err := client.Get(effectivePriorityURL)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	next := map[string]int{}
	if json.NewDecoder(resp.Body).Decode(&next) != nil {
		return
	}
	if old := quotaBonus.Load(); old != nil && maps.Equal(*old, next) {
		return
	}
	quotaBonus.Store(&next)
	m.syncSchedulerFromSnapshot(m.snapshotAuths())
}
