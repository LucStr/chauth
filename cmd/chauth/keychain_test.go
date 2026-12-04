package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LucStr/chauth/internal/chapi"
	"github.com/LucStr/chauth/internal/connect"
)

type lockedKeychain struct{}

func (lockedKeychain) Get(string) (string, error) { return "", errors.New("keychain locked") }
func (lockedKeychain) Set(string, string) error {
	return errors.New("failed to unlock correct collection '/org/freedesktop/secrets/collection/login'")
}
func (lockedKeychain) Delete(string) error { return errors.New("keychain locked") }

// TestLockedKeychain: with a keychain that keeps nothing, login and connect each log in once, warn
// once that the token is in memory only, and connect reuses it; nothing is written under $HOME.
func TestLockedKeychain(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	var logins, refreshes atomic.Int32
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"authorization_endpoint":"http://%s/authorize","token_endpoint":"http://%s/token"}`, r.Host, r.Host)
		case "/token":
			_ = r.ParseForm()
			switch r.PostForm.Get("grant_type") {
			case "authorization_code":
				logins.Add(1)
			case "refresh_token":
				if r.PostForm.Get("refresh_token") != "refresh-1" {
					http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
					return
				}
				refreshes.Add(1)
			}
			// expires_in 1 is below the reuse margin, so every request refreshes from memory.
			fmt.Fprintf(w, `{"access_token":"tok","refresh_token":"refresh-1","expires_in":1}`)
		}
	}))
	defer issuer.Close()
	serve := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case chapi.AccessPath:
			fmt.Fprint(w, `[{"instance":"main","level":"read","databases":[{"database":"core","level":"read"}],"roles":[]}]`)
		default:
			fmt.Fprint(w, `{"instances":[]}`)
		}
	}))
	defer serve.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serve.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	prevKeychain, prevBrowser := keychain, browser
	t.Cleanup(func() { keychain, browser = prevKeychain, prevBrowser })
	keychain = lockedKeychain{}
	browser = func(authURL string) error {
		u, _ := url.Parse(authURL)
		q := u.Query()
		go func() {
			if resp, err := http.Get(q.Get("redirect_uri") + "?code=c&state=" + url.QueryEscape(q.Get("state"))); err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	zero := 0
	f := &connect.File{CallbackPort: &zero, Environments: map[string]*connect.EnvConfig{"prod": {
		Server: "localhost:9440", HTTPServer: serve.URL, ServerCA: ca,
		Token: connect.TokenConfig{Login: "browser", Issuer: issuer.URL, ClientID: "cli",
			AuthorizationDetails: []byte(`[{"type":"clickhouse","locations":["https://clickhouse.example.com"],"identifier":"*","actions":["read"]}]`)},
	}}}
	ctx := context.Background()
	tests := []struct {
		name      string
		run       func(log *slog.Logger) error
		warning   string
		refreshes int32
	}{
		{"login succeeds and warns", func(log *slog.Logger) error { return runLogin(ctx, f, "prod", log) }, shortLivedMemoryOnly, 1},
		{"connect logs in once, then refreshes from memory", func(log *slog.Logger) error {
			c, err := newConnector(f, 0, log)
			if err != nil {
				return err
			}
			c.LogInMissing(ctx)
			e, _ := c.Env("prod")
			for range 3 {
				if _, err := e.Tokens.(*connect.Connector).TokenWithoutLogin(ctx); err != nil {
					return err
				}
				time.Sleep(10 * time.Millisecond)
			}
			return nil
		}, connect.ConnectMemoryOnly, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logins.Store(0)
			refreshes.Store(0)
			var logs bytes.Buffer
			if err := tt.run(slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(logs.String(), strconv.Quote(tt.warning)); n != 1 || strings.Count(logs.String(), "level=WARN") != 1 ||
				!strings.Contains(logs.String(), "env=prod") {
				t.Fatalf("want warning %q once, as the only warning, with env=prod; got %d:\n%s", tt.warning, n, logs.String())
			}
			if logins.Load() != 1 || refreshes.Load() != tt.refreshes {
				t.Fatalf("logins %d, refreshes %d; want 1, %d", logins.Load(), refreshes.Load(), tt.refreshes)
			}
			if entries, _ := os.ReadDir(home); len(entries) != 0 {
				t.Fatalf("files written under HOME: %v", entries)
			}
		})
	}
}
