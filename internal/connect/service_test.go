package connect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestService: install restarts a service that already runs, and an uninstall that cannot stop it says
// so and keeps its file.
func TestService(t *testing.T) {
	previous := goos
	defer func() { goos = previous }()
	// The fake logs its verb and fails for the one in $FAILS; "missing" is an agent that is not loaded.
	const fake = `#!/bin/sh
[ "$1" = --user ] && shift
echo "$1" >> "$VERBS"
if [ "$1" = print ] && [ "$FAILS" = missing ]; then echo 'Could not find service "x" in domain for user gui: 501' >&2; exit 113; fi
if [ "$1" = "$FAILS" ]; then echo refused >&2; exit 1; fi
`
	bin := t.TempDir()
	for _, name := range []string{"systemctl", "launchctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tt := range []struct {
		goos, action, fails string
		installed           bool
		want                string // the verbs run, in order
		ok, file            bool   // file: the definition exists afterwards
	}{
		{"linux", "install", "", true, "daemon-reload enable restart", true, true},
		{"linux", "install", "", false, "daemon-reload enable restart", true, true},
		{"linux", "install", "restart", true, "daemon-reload enable restart", false, true},
		{"linux", "uninstall", "", true, "disable daemon-reload", true, false},
		{"linux", "uninstall", "disable", true, "disable", false, true},
		{"linux", "uninstall", "", false, "", true, false},
		{"darwin", "install", "", true, "print bootout bootstrap", true, true},
		{"darwin", "install", "missing", false, "print bootstrap", true, true},
		{"darwin", "install", "bootout", true, "print bootout", false, true},
		{"darwin", "uninstall", "", true, "print bootout", true, false},
		{"darwin", "uninstall", "missing", true, "print", true, false},
		{"darwin", "uninstall", "print", true, "print", false, true},
		{"darwin", "uninstall", "bootout", true, "print bootout", false, true},
	} {
		goos = tt.goos
		home := t.TempDir()
		verbs := filepath.Join(home, "verbs")
		t.Setenv("HOME", home)
		t.Setenv("VERBS", verbs)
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
		ran, _ := os.ReadFile(verbs)
		_, statErr := os.Stat(file)
		if got := strings.Join(strings.Fields(string(ran)), " "); got != tt.want || (err == nil) != tt.ok || (statErr == nil) != tt.file {
			t.Errorf("%s %s, installed %v, %q failing: ran %q, err %v, file kept %v", tt.goos, tt.action, tt.installed, tt.fails, got, err, statErr == nil)
		}
	}
}
