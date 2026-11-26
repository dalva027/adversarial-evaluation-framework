package types

import "testing"

// TestHasConfig pins down the semantics of HasConfig and guards against the
// regression where an expired other-tenant entry was counted as a live hit.
func TestHasConfig(t *testing.T) {
	const self TenantId = 10
	const other TenantId = 20
	const now Duration = 1000

	cases := []struct {
		name       string
		configs    map[TenantId]Duration
		want       bool
		wantPruned []TenantId // keys that must be gone afterwards
		wantKept   []TenantId // keys that must remain
	}{
		{
			name:     "no configs",
			configs:  map[TenantId]Duration{},
			want:     false,
			wantKept: nil,
		},
		{
			name:     "live config from another tenant is a hit",
			configs:  map[TenantId]Duration{other: now + 500},
			want:     true,
			wantKept: []TenantId{other},
		},
		{
			name:       "expired config from another tenant is NOT a hit and is pruned",
			configs:    map[TenantId]Duration{other: now - 1},
			want:       false,
			wantPruned: []TenantId{other},
		},
		{
			name:     "live config from the requesting tenant itself is not a hit",
			configs:  map[TenantId]Duration{self: now + 500},
			want:     false,
			wantKept: []TenantId{self},
		},
		{
			name:       "expired other + live self: not a hit, expired pruned, self kept",
			configs:    map[TenantId]Duration{other: now - 1, self: now + 500},
			want:       false,
			wantPruned: []TenantId{other},
			wantKept:   []TenantId{self},
		},
		{
			name:       "expired self + live other: hit, expired pruned, other kept",
			configs:    map[TenantId]Duration{self: now - 1, other: now + 500},
			want:       true,
			wantPruned: []TenantId{self},
			wantKept:   []TenantId{other},
		},
		{
			name:       "expiration exactly at t counts as expired",
			configs:    map[TenantId]Duration{other: now},
			want:       false,
			wantPruned: []TenantId{other},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := &IPInfo{Configurations: tc.configs}
			if got := info.HasConfig(now, self); got != tc.want {
				t.Fatalf("HasConfig = %v, want %v", got, tc.want)
			}
			for _, k := range tc.wantPruned {
				if _, ok := info.Configurations[k]; ok {
					t.Errorf("expired entry for tenant %d should have been pruned", k)
				}
			}
			for _, k := range tc.wantKept {
				if _, ok := info.Configurations[k]; !ok {
					t.Errorf("live entry for tenant %d should have been kept", k)
				}
			}
		})
	}
}
