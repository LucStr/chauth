package connect

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestService: install restarts a service that already runs, and an uninstall that cannot stop it says
// so and keeps its file.
func TestService(t *testing.T) {
	previous := goos
	defer func() { goos = previous }()
	// The fake logs each command and fails for the verb in $FAILS; "missing" is an agent that is not
	// loaded, "slow" one that is still stopping when bootout answers.
	const fake = `#!/bin/sh
echo "$*" >> "$RAN"
[ "$1" = --user ] && shift
if [ "$1" = print ] && { [ "$FAILS" = missing ] || [ -e "$RAN.gone" ]; }; then echo 'Could not find service "x" in domain for user gui: 501' >&2; exit 113; fi
if [ "$1" = "$FAILS" ]; then echo refused >&2; exit 1; fi
if [ "$1" = print ] && [ -e "$RAN.stopping" ]; then : > "$RAN.gone"; fi
if [ "$1" = bootout ] && [ "$FAILS" = slow ]; then : > "$RAN.stopping"; echo 'Boot-out failed: 36: Operation now in progress' >&2; exit 36; fi
if [ "$1" = bootout ]; then : > "$RAN.gone"; fi
exit 0
`
	bin := t.TempDir()
	for _, name := range []string{"systemctl", "launchctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin) // never the real service manager
	for _, tt := range []struct {
		goos, action, fails string
		installed           bool
		want                string // the commands run, in order; U is the unit, A the agent, P its file
		ok, file            bool   // file: the definition exists afterwards
	}{
		{"linux", "install", "", true, "--user daemon-reload; --user enable U; --user restart U", true, true},
		{"linux", "install", "", false, "--user daemon-reload; --user enable U; --user restart U", true, true},
		{"linux", "install", "restart", true, "--user daemon-reload; --user enable U; --user restart U", false, true},
		{"linux", "uninstall", "", true, "--user disable --now U; --user daemon-reload", true, false},
		{"linux", "uninstall", "disable", true, "--user disable --now U", false, true},
		{"linux", "uninstall", "", false, "", true, false},
		{"darwin", "install", "", true, "print A; bootout A; print A; bootstrap gui P", true, true},
		{"darwin", "install", "missing", false, "print A; bootstrap gui P", true, true},
		{"darwin", "install", "bootout", true, "print A; bootout A", false, true},
		{"darwin", "uninstall", "", true, "print A; bootout A; print A", true, false},
		{"darwin", "uninstall", "slow", true, "print A; bootout A; print A; print A", true, false},
		{"darwin", "uninstall", "missing", true, "print A", true, false},
		{"darwin", "uninstall", "print", true, "print A", false, true},
		{"darwin", "uninstall", "bootout", true, "print A; bootout A", false, true},
	} {
		goos = tt.goos
		home := t.TempDir()
		ran := filepath.Join(home, "ran")
		t.Setenv("HOME", home)
		t.Setenv("RAN", ran)
		t.Setenv("FAILS", tt.fails)
		file := filepath.Join(home, ".config", "systemd", "user", "chauth-connect.service")
		if tt.goos == "darwin" {
			file = filepath.Join(home, "Library", "LaunchAgents", "dev.chauth.connect.plist")
		}
		if tt.installed {
			if err := writeFile(file, "old"); err != nil {
				t.Fatal(err)
			}
		}
		err := ServiceCommand([]string{tt.action, "--config", filepath.Join(home, "connect.yaml")}, func(p string) string { return p })
		out, _ := os.ReadFile(ran)
		domain := "gui/" + strconv.Itoa(os.Getuid())
		got := strings.NewReplacer("chauth-connect.service", "U", domain+"/dev.chauth.connect", "A", file, "P", domain, "gui", "\n", "; ").Replace(strings.TrimSpace(string(out)))
		_, statErr := os.Stat(file)
		if got != tt.want || (err == nil) != tt.ok || (statErr == nil) != tt.file {
			t.Errorf("%s %s, installed %v, %q failing: ran %q, err %v, file kept %v", tt.goos, tt.action, tt.installed, tt.fails, got, err, statErr == nil)
		}
	}
}
