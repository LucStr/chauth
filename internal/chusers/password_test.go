package chusers

import (
	"strings"
	"testing"
)

func TestPassword(t *testing.T) {
	allowed := strings.Join(passwordClasses, "")
	seen := map[string]bool{}
	for range 10000 {
		p := password()
		if len(p) != 32 || strings.Trim(p, allowed) != "" || seen[p] {
			t.Fatalf("password %q: length %d, outside the allowed set or repeated", p, len(p))
		}
		seen[p] = true
		for _, class := range passwordClasses {
			n := 0
			for _, r := range p {
				if strings.ContainsRune(class, r) {
					n++
				}
			}
			if n < 2 {
				t.Fatalf("password %q has %d of %q, want at least 2", p, n, class)
			}
		}
	}
}

// TestNames: no subject or email gives a person's temp user the self-test user's shape, and both keep the
// prefix the admin's CREATE USER grant and the sweep match.
func TestNames(t *testing.T) {
	m := &Manager{prefix: "chauth_tmp_", nonce: "abcdef"}
	names := []string{"selftest", "selftest_x", "_selftest", "__", "Self_Test-1", "", "üñî"}
	for _, sub := range names {
		for _, email := range names {
			user, self := m.userName(Key{Subject: sub, Email: email}), m.selfTestName()
			if !strings.HasPrefix(user, m.prefix) || strings.HasPrefix(user, m.prefix+"_") || !validName(user) {
				t.Errorf("subject %q, email %q: user %q", sub, email, user)
			}
			if !strings.HasPrefix(self, m.prefix+"_selftest_"+m.nonce) || !validName(self) {
				t.Errorf("self-test user %q", self)
			}
		}
	}
}

func TestUserName(t *testing.T) {
	m := &Manager{prefix: "chauth_tmp_", nonce: "abcdef"}
	const sub = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed"
	tests := []struct {
		name, email, want string
	}{
		{"email", "mari@example.com", "chauth_tmp_mari_1b9d6bcd_"},
		{"mixed case and separators", "Mari.Van-Dijk+ch@example.com", "chauth_tmp_mari_van_dijk_ch_1b9d6bcd_"},
		{"no at sign", "ci-runner", "chauth_tmp_ci_runner_1b9d6bcd_"},
		{"cut to 24", strings.Repeat("a", 40) + "@example.com", "chauth_tmp_" + strings.Repeat("a", 24) + "_1b9d6bcd_"},
		{"cut at a separator", strings.Repeat("a", 23) + ".b@example.com", "chauth_tmp_" + strings.Repeat("a", 23) + "_1b9d6bcd_"},
		{"nothing readable", "üñî@example.com", "chauth_tmp_1b9d6bcd_"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := m.userName(Key{Subject: sub, Email: tt.email})
			if !strings.HasPrefix(got, tt.want+m.nonce) || len(got) != len(tt.want)+12 {
				t.Errorf("userName = %q, want %q plus nonce and 6 random characters", got, tt.want)
			}
		})
	}
}
