package connect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// oidcIssuer answers discovery, and POST /token with token.
func oidcIssuer(t *testing.T, token http.HandlerFunc) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			token(w, r)
			return
		}
		fmt.Fprintf(w, `{"issuer":"http://%[1]s","authorization_endpoint":"http://%[1]s/authorize","token_endpoint":"http://%[1]s/token"}`, r.Host)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func loginConnector(t *testing.T, issuer string, store TokenStore, open func(string) error) *Connector {
	t.Helper()
	c := New(Options{Issuer: issuer, ClientID: "cli", Store: store, StoreKey: "k", OpenBrowser: open}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return c
}

// brokenStore holds a login it can neither replace nor delete.
type brokenStore struct{ memStore }

func (brokenStore) Set(string, string) error { return errors.New("keychain locked") }
func (brokenStore) Delete(string) error      { return errors.New("keychain locked") }

// TestStoreDecides: while connect runs, ls, login and logout run in processes of their own. Its next
// token comes from what they left in the store, and from memory only when saving failed.
func TestStoreDecides(t *testing.T) {
	const browser = "opened the browser"
	// expires_in 1 is below accessMargin: every token is a refresh.
	// Refresh tokens work once: "<who>-<n>" gives an access token of who and "<who>-<n+1>".
	n, used := 0, map[string]bool{}
	var during func() // runs while the issuer answers a refresh
	issuer := oidcIssuer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		old := r.PostForm.Get("refresh_token")
		who, _, ok := strings.Cut(old, "-")
		if during != nil {
			during()
			during = nil
		}
		if !ok || used[old] {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		used[old] = true
		n++
		fmt.Fprintf(w, `{"access_token":"%s","refresh_token":"%s-%d","expires_in":1}`, who, who, n)
	})
	process := func(store TokenStore) func() string {
		opened := false
		var cancel context.CancelFunc
		c := loginConnector(t, issuer.URL, store, func(string) error { opened = true; cancel(); return nil })
		return func() string {
			var ctx context.Context
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()
			tok, err := c.Token(ctx)
			if opened {
				opened = false
				return browser
			}
			if err != nil {
				return err.Error()
			}
			return tok
		}
	}
	for _, tt := range []struct {
		name   string
		broken bool
		change func(memStore) // by another process, after connect's first token
		want   string
		during bool // the change happens while the next refresh is on its way
	}{
		{"nothing changed", false, func(memStore) {}, "alice", false},
		{"ls refreshed", false, func(s memStore) {
			if got := process(s)(); got != "alice" {
				t.Errorf("ls: %q", got)
			}
		}, "alice", false},
		{"another process used the token up first", false, func(s memStore) { used[s["k"]] = true; s["k"] = "alice-new" }, "alice", true},
		{"login as bob", false, func(s memStore) { s["k"] = "bob-x" }, "bob", false},
		{"logout", false, func(s memStore) { delete(s, "k") }, browser, false},
		{"nothing can be saved", true, func(memStore) {}, "alice", false},
		{"nothing can be saved, login as bob", true, func(s memStore) { s["k"] = "bob-y" }, "bob", false},
		{"login as bob during a refresh", false, func(s memStore) { s["k"] = "bob-z" }, "bob", true},
		{"logout during a refresh", false, func(s memStore) { delete(s, "k") }, browser, true},
	} {
		store := memStore{"k": "alice-" + tt.name}
		var connect func() string
		if tt.broken {
			connect = process(brokenStore{store})
		} else {
			connect = process(store)
		}
		if tt.during {
			during = func() { tt.change(store) }
		} else {
			if got := connect(); got != "alice" {
				t.Fatalf("%s: first token %q", tt.name, got)
			}
			tt.change(store)
		}
		for range 2 {
			if got := connect(); got != tt.want {
				t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
			}
		}
		if tt.want == "bob" && !tt.broken && !strings.HasPrefix(store["k"], "bob-") || tt.want == browser && store["k"] != "" {
			t.Errorf("%s: stored %q", tt.name, store["k"])
		}
	}
}

// TestRefreshFailures: only the issuer's word that a refresh token is no longer valid asks for a new
// login; anything else passes by itself, opens no browser and leaves the stored token alone.
func TestRefreshFailures(t *testing.T) {
	fail := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { http.Error(w, body, status) }
	}
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected.Add(1)
		fmt.Fprint(w, `{"access_token":"from elsewhere","expires_in":3600}`)
	}))
	defer target.Close()
	for _, tt := range []struct {
		name   string
		answer http.HandlerFunc
		opens  bool
	}{
		{"invalid_grant", fail(400, `{"error":"invalid_grant"}`), true},
		{"another OAuth error", fail(400, `{"error":"temporarily_unavailable"}`), false},
		{"5xx", fail(503, "upstream down"), false},
		{"5xx that says invalid_grant", fail(503, `{"error":"invalid_grant"}`), false},
		{"an answer that quotes the token", fail(400, `{"error":"invalid_request","error_description":"bad token stored"}`), false},
		{"connection lost", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, false},
		{"redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		}, false},
	} {
		opened := 0
		store := memStore{"k": "stored"}
		ctx, cancel := context.WithCancel(context.Background())
		c := loginConnector(t, oidcIssuer(t, tt.answer).URL, store, func(string) error { opened++; cancel(); return nil })
		if _, err := c.TokenWithoutLogin(ctx); err == nil || errors.Is(err, ErrLoginRequired) != tt.opens {
			t.Errorf("%s, without a login: %v", tt.name, err)
		}
		tok, err := c.Token(ctx)
		cancel()
		if err != nil && (errors.Is(err, ErrRefreshUnavailable) == tt.opens || strings.Contains(err.Error(), "bad token stored")) {
			t.Errorf("%s: %v", tt.name, err)
		}
		if err == nil || (opened == 1) != tt.opens || store["k"] != "stored" {
			t.Errorf("%s: token %q, err %v, browser opened %d times, stored %q", tt.name, tok, err, opened, store["k"])
		}
	}
	if n := redirected.Load(); n != 0 {
		t.Errorf("%d token requests followed a redirect", n)
	}
}

// TestLogin: a login never falls back to the stored token, even one that works, and an answer to
// another login is refused while this one waits on.
func TestLogin(t *testing.T) {
	for _, tt := range []struct {
		name, refreshToken string // of the new login
		store              func(memStore) TokenStore
		stored             string // afterwards
		err                string
	}{
		{"saved", "new", func(s memStore) TokenStore { return s }, "new", ""},
		{"cannot be saved", "new", func(s memStore) TokenStore { return brokenStore{s} }, "works", ""},
		{"gives no refresh token", "", func(s memStore) TokenStore { return s }, "", ""},
		{"gives no refresh token and the old one stays", "", func(s memStore) TokenStore { return brokenStore{s} }, "works", "keychain locked"},
	} {
		issuer := oidcIssuer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			fmt.Fprintf(w, `{"access_token":"by %s","refresh_token":%q,"expires_in":3600}`, r.PostForm.Get("grant_type"), tt.refreshToken)
		})
		foreign := make(chan int, 1)
		store := memStore{"k": "works"}
		c := loginConnector(t, issuer.URL, tt.store(store), func(authURL string) error {
			u, _ := url.Parse(authURL)
			go func() {
				for _, state := range []string{"foreign", u.Query().Get("state")} {
					resp, err := http.Get(u.Query().Get("redirect_uri") + "?code=c&state=" + url.QueryEscape(state))
					if err != nil {
						foreign <- 0
						return
					}
					resp.Body.Close()
					if state == "foreign" {
						foreign <- resp.StatusCode
					}
				}
			}()
			return nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := c.Login(ctx)
		if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
			t.Errorf("%s: err %v, want %q", tt.name, err, tt.err)
		}
		if err == nil {
			select {
			case status := <-foreign:
				if status != http.StatusBadRequest {
					t.Errorf("%s: a callback with a foreign state got %d", tt.name, status)
				}
			default:
				t.Errorf("%s: no browser login ran", tt.name)
			}
			if tok, err := c.Token(ctx); tok != "by authorization_code" {
				t.Errorf("%s: token %q, %v", tt.name, tok, err)
			}
		}
		cancel()
		if store["k"] != tt.stored {
			t.Errorf("%s: stored %q, want %q", tt.name, store["k"], tt.stored)
		}
	}
}

// TestStoreKeepsChanging: a login that others keep replacing is there, so no browser opens for it.
func TestStoreKeepsChanging(t *testing.T) {
	requests, store := 0, memStore{"k": "0"}
	issuer := oidcIssuer(t, func(w http.ResponseWriter, _ *http.Request) {
		requests++
		store["k"] += "0"
		fmt.Fprint(w, `{"access_token":"a","refresh_token":"r","expires_in":3600}`)
	})
	c := loginConnector(t, issuer.URL, store, func(string) error { return errors.New("opened the browser") })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.Token(ctx); !errors.Is(err, ErrRefreshUnavailable) {
		t.Errorf("err %v, want ErrRefreshUnavailable", err)
	}
	if requests != 3 {
		t.Errorf("%d refreshes, want 3", requests)
	}
}

// lockedStore cannot be read or written while locked.
type lockedStore struct {
	memStore
	locked *bool
}

func (s lockedStore) Get(k string) (string, error) {
	if *s.locked {
		return "", errors.New("keychain locked")
	}
	return s.memStore.Get(k)
}

func (s lockedStore) Set(k, v string) error {
	if *s.locked {
		return errors.New("keychain locked")
	}
	return s.memStore.Set(k, v)
}

func (s lockedStore) Delete(k string) error {
	if *s.locked {
		return errors.New("keychain locked")
	}
	return s.memStore.Delete(k)
}

// TestUnlockAfterLogin: a login made while the keychain was locked is saved once it opens, unless
// another login is there: either may be the newer, so neither is used and nothing is overwritten.
func TestUnlockAfterLogin(t *testing.T) {
	const browser = "opened the browser"
	for _, tt := range []struct{ name, stored, refreshToken, meanwhile, want, after string }{
		{"empty keychain", "", "bob", "", "bob", "bob"},
		{"another login", "alice", "bob", "", browser, "alice"},
		{"another login, none to save here", "alice", "", "", browser, "alice"},
		{"the login from before", "alice", "bob", "alice", "bob", "bob"},
		{"another login since the last read", "alice", "bob", "carol", browser, "carol"},
	} {
		issuer := oidcIssuer(t, func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			if who := r.PostForm.Get("refresh_token"); who != "" {
				fmt.Fprintf(w, `{"access_token":%q,"expires_in":1}`, who) // the refresh token stays as it was
				return
			}
			fmt.Fprintf(w, `{"access_token":"bob","refresh_token":%q,"expires_in":1}`, tt.refreshToken)
		})
		locked, logins := tt.meanwhile == "", 0
		store := lockedStore{memStore{"k": tt.stored}, &locked}
		c := loginConnector(t, issuer.URL, store, func(authURL string) error {
			u, _ := url.Parse(authURL)
			state := u.Query().Get("state")
			if logins++; logins > 1 {
				state += "&error=" + browser
			}
			go func() {
				if resp, err := http.Get(u.Query().Get("redirect_uri") + "?code=c&state=" + strings.ReplaceAll(state, " ", "+")); err == nil {
					resp.Body.Close()
				}
			}()
			return nil
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var logs strings.Builder
		c.log = slog.New(slog.NewTextHandler(&logs, nil))
		if tt.meanwhile != "" { // read once, then locked and changed by another process
			if tok, err := c.Token(ctx); tok != tt.stored {
				t.Fatalf("%q, %v", tok, err)
			}
			locked, store.memStore["k"] = true, tt.meanwhile
		}
		if err := c.Login(ctx); err != nil {
			t.Fatal(err)
		}
		if warned := strings.Contains(logs.String(), "could not clear"); warned != (tt.refreshToken == "") {
			t.Errorf("%s: warned %v:\n%s", tt.name, warned, logs.String())
		}
		locked = false
		for range 2 {
			got, err := c.Token(ctx)
			if err != nil && strings.Contains(err.Error(), browser) {
				got = browser
			}
			if got != tt.want || store.memStore["k"] != tt.after {
				t.Errorf("%s: %q, %v, stored %q; want %q, %q", tt.name, got, err, store.memStore["k"], tt.want, tt.after)
			}
		}
		cancel()
	}
}

// TestCachedToken: a valid access token is handed out without asking the store or the issuer.
func TestCachedToken(t *testing.T) {
	refreshes := 0
	issuer := oidcIssuer(t, func(w http.ResponseWriter, _ *http.Request) {
		refreshes++
		fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"new"}`, jwtExpiring(time.Now().Add(time.Hour))) // no expires_in
	})
	store := memStore{"k": "old"}
	c := loginConnector(t, issuer.URL, store, nil)
	first, err := c.Token(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	store["k"] = "another login"
	if tok, err := c.Token(context.Background()); tok != first || refreshes != 1 || store["k"] != "another login" {
		t.Errorf("%q, %v after %d refreshes, stored %q", tok, err, refreshes, store["k"])
	}
}

// TestDiscover: the login code and the refresh token go only to https addresses of the issuer asked for.
func TestDiscover(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(body, "http://") {
			http.Redirect(w, r, body, http.StatusFound)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	doc := func(issuer, authorize, token string) string {
		return fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q}`, issuer, authorize, token)
	}
	const authorize, token = "https://a.example.com/authorize", "https://a.example.com/token"
	for name, tt := range map[string]struct{ issuer, body, err string }{
		"valid":                   {srv.URL, doc(srv.URL, authorize, token), ""},
		"trailing slash":          {srv.URL, doc(srv.URL+"/", authorize, token), ""},
		"another issuer":          {srv.URL, doc("https://other.example.com", authorize, token), `calls itself "https://other.example.com"`},
		"no issuer":               {srv.URL, doc("", authorize, token), "calls itself"},
		"plain authorization URL": {srv.URL, doc(srv.URL, "http://a.example.com/authorize", token), "authorization_endpoint: http://a.example.com must use https"},
		"plain token URL":         {srv.URL, doc(srv.URL, authorize, "http://a.example.com/token"), "token_endpoint: http://a.example.com must use https"},
		"missing token URL":       {srv.URL, doc(srv.URL, authorize, ""), "token_endpoint"},
		"redirect to plain http":  {srv.URL, "http://a.example.com/discovery", "http://a.example.com must use https"},
	} {
		body = tt.body
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := discover(ctx, tt.issuer)
		cancel()
		if (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%s: %v, want %q", name, err, tt.err)
		}
	}
	f := &File{Environments: map[string]*EnvConfig{"prod": {Server: "s:1", HTTPServer: "https://s", Token: TokenConfig{Login: "browser", ClientID: "c", Issuer: "http://auth.example.com/"}}}}
	if err := f.Validate(); err == nil || !strings.Contains(err.Error(), "environment prod: token.issuer: http://auth.example.com must use https") {
		t.Errorf("Validate: %v", err)
	}
}
