package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LucStr/chauth/internal/connect"
)

type lockedKeychain struct{}

func (lockedKeychain) Get(string) (string, error) { return "", errors.New("keychain locked") }
func (lockedKeychain) Set(string, string) error {
	return errors.New("failed to unlock correct collection '/org/freedesktop/secrets/collection/login'")
}
func (lockedKeychain) Delete(string) error { return errors.New("keychain locked") }

// TestLockedKeychain: with a keychain that keeps nothing, login fails instead of looking done, and
// connect logs in once and reuses the refresh token held in memory; nothing is written under $HOME.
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
		Server: "localhost:9440", HTTPServer: "https://localhost:8443",
		Token: connect.TokenConfig{Login: "browser", Issuer: issuer.URL, ClientID: "cli"},
	}}}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	tests := []struct {
		name      string
		run       func(t *testing.T) error
		wantErr   error
		refreshes int32
	}{
		{"login refuses to look done", func(*testing.T) error { return runLogin(ctx, f, "prod", quiet) }, errNoKeychain, 0},
		{"connect logs in once, then refreshes from memory", func(t *testing.T) error {
			c, err := newConnector(f, 0, quiet)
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
		}, nil, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logins.Store(0)
			refreshes.Store(0)
			if err := tt.run(t); !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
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
