package main

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LucStr/chauth/internal/chapi"
	"github.com/LucStr/chauth/internal/connect"
)

// TestEnvCommands: env add writes a valid browser environment from discovery, a re-add forgets the
// stored login of the old grant, and env remove drops the environment, its listener and its login.
func TestEnvCommands(t *testing.T) {
	serve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != chapi.DiscoveryPath {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"native":"%s:9440","http":"https://%s","issuer":"https://auth.example.com/","audience":"https://ch.example.com","cli_client_id":"cli","instances":[]}`,
			strings.Split(r.Host, ":")[0], r.Host)
	}))
	defer serve.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serve.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "chauth", "connect.yaml")
	t.Chdir(dir)
	prev := keychain
	t.Cleanup(func() { keychain = prev })
	store := memStore{}
	keychain = store
	host := strings.TrimPrefix(serve.URL, "https://")

	steps := []struct {
		args    []string
		err     string
		envs    int
		write   bool
		forgets bool
	}{
		{[]string{"add", "prod", host, "--ca", "ca.pem", "--no-login", "--config", cfg}, "", 1, false, false},
		{[]string{"add", "prod", host, "--write", "--ca", ca, "--no-login", "--config", cfg}, "", 1, true, true},
		{[]string{"add", "bad/name", host, "--ca", ca, "--no-login", "--config", cfg}, "must be non-empty without '/'", 1, true, false},
		{[]string{"list", "--config", cfg}, "", 1, true, false},
		{[]string{"remove", "test", "--config", cfg}, "environments: prod", 1, true, false},
		{[]string{"remove", "prod", "--config", cfg}, "", 0, false, true},
	}
	for _, s := range steps {
		before, err := connect.LoadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		key := "none"
		if e := before.Environments["prod"]; e != nil {
			key = connect.KeychainKey("prod", e.Token)
		}
		store[key] = "refresh"
		err = envCmd(s.args)
		if (err == nil) != (s.err == "") || err != nil && !strings.Contains(err.Error(), s.err) {
			t.Fatalf("%v: err %v, want %q", s.args, err, s.err)
		}
		f, err := connect.LoadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Environments) != s.envs {
			t.Fatalf("%v: %d environments, want %d", s.args, len(f.Environments), s.envs)
		}
		if _, stored := store[key]; stored == s.forgets {
			t.Errorf("%v: stored login kept %v", s.args, stored)
		}
		if s.envs == 1 {
			if err := f.Validate(); err != nil {
				t.Fatalf("%v: %v", s.args, err)
			}
			if e := f.Environments["prod"]; e.HTTPServer != serve.URL || e.ServerCA != ca || strings.Contains(string(e.Token.AuthorizationDetails), `"write"`) != s.write {
				t.Errorf("%v: %+v", s.args, e)
			}
		}
	}
}
