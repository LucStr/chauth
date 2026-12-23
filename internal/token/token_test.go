package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/LucStr/chauth/internal/config"
)

// TestUnknownKeyRefetch: tokens signed by keys the issuer does not publish fetch the key set at
// most once per refetchEvery; a key the issuer adds is picked up at the next allowed fetch, and a
// failed fetch is retried after retryAfter, not after a whole window.
func TestUnknownKeyRefetch(t *testing.T) {
	known, _ := rsa.GenerateKey(rand.Reader, 2048)
	added, _ := rsa.GenerateKey(rand.Reader, 2048)
	third, _ := rsa.GenerateKey(rand.Reader, 2048)
	var failNext atomic.Bool
	var mu sync.Mutex
	published := []jose.JSONWebKey{{Key: &known.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}
	var fetches atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256", "HS256"}})
		case "/jwks":
			fetches.Add(1)
			if failNext.Swap(false) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: published})
		}
	}))
	defer srv.Close()
	sign := func(key *rsa.PrivateKey, kid string) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(map[string]any{"iss": srv.URL, "aud": "aud", "sub": "s", "email": "a@example.com",
			"client_id": "cli", "exp": time.Now().Add(time.Hour).Unix()}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud", UsernameClaim: "email", ClientIDClaim: "client_id", AllowedClients: []string{"cli"}})
	v.Start(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	stranger, _ := rsa.GenerateKey(rand.Reader, 2048)
	age := func() {
		k := v.keys.Load()
		k.mu.Lock()
		k.fetchedAt = k.fetchedAt.Add(-refetchEvery - time.Second)
		k.mu.Unlock()
	}
	steps := []struct {
		name   string
		before func()
		token  string
		ok     bool
		want   int32 // fetches after the step
	}{
		{"known key", nil, sign(known, "k1"), true, 1},
		{"unknown kid right after the first fetch", nil, sign(stranger, "nope"), false, 1},
		{"unknown kid once the window passed", age, sign(stranger, "nope"), false, 2},
		{"unknown kid again", nil, sign(stranger, "nope"), false, 2},
		{"bad signature under a known kid", nil, sign(stranger, "k1"), false, 2},
		{"rotated key before the window passed", func() {
			mu.Lock()
			published = append(published, jose.JSONWebKey{Key: &added.PublicKey, KeyID: "k2", Algorithm: "RS256", Use: "sig"})
			mu.Unlock()
		}, sign(added, "k2"), false, 2},
		{"rotated key after it", age, sign(added, "k2"), true, 3},
		{"rotation while the issuer fails", func() {
			mu.Lock()
			published = append(published, jose.JSONWebKey{Key: &third.PublicKey, KeyID: "k3", Algorithm: "RS256", Use: "sig"})
			mu.Unlock()
			failNext.Store(true)
			age()
		}, sign(third, "k3"), false, 4},
		{"within the retry backoff", nil, sign(third, "k3"), false, 4},
		{"after the retry backoff", func() {
			k := v.keys.Load()
			k.mu.Lock()
			k.failedAt = k.failedAt.Add(-retryAfter - 100*time.Millisecond)
			k.mu.Unlock()
		}, sign(third, "k3"), true, 5},
	}
	for _, s := range steps {
		if s.before != nil {
			s.before()
		}
		for range 20 {
			if _, err := v.Verify(ctx, s.token); (err == nil) != s.ok {
				t.Fatalf("%s: err %v, want ok %v", s.name, err, s.ok)
			}
		}
		if got := fetches.Load(); got != s.want {
			t.Fatalf("%s: %d key-set fetches, want %d", s.name, got, s.want)
		}
	}
}

// TestStartRetriesSilentIssuer: an issuer that accepts the first request and never answers is asked again.
func TestStartRetriesSilentIssuer(t *testing.T) {
	previous := discoverTimeout
	discoverTimeout = 200 * time.Millisecond
	defer func() { discoverTimeout = previous }()
	for _, silent := range []string{"/.well-known/openid-configuration", "/jwks"} {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		var asked atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == silent && asked.Add(1) == 1 {
				<-r.Context().Done()
				return
			}
			if r.URL.Path == "/jwks" {
				_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
				return
			}
			fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q}`, srv.URL, srv.URL+"/jwks")
		}))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud", UsernameClaim: "email"})
		v.Start(ctx, slog.New(slog.DiscardHandler))
		if !v.Ready() {
			t.Errorf("%s was silent once: not ready", silent)
		}
		cancel()
		srv.CloseClientConnections()
		srv.Close()
	}
}

// TestPlainKeySetURL: keys that arrive over plain http could be anyone's.
func TestPlainKeySetURL(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":"http://keys.example.com/jwks"}`, srv.URL)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud"})
	if err := v.discover(ctx); err == nil || !strings.Contains(err.Error(), "jwks_uri: http://keys.example.com must use https") {
		t.Errorf("err %v", err)
	}
}

// TestUnusableKeySet: a key set without a key that can sign a token is a failed fetch: working keys
// stay, and serve does not start on it.
func TestUnusableKeySet(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}
	var published atomic.Value // []jose.JSONWebKey
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/jwks" {
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: published.Load().([]jose.JSONWebKey)})
			return
		}
		fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"id_token_signing_alg_values_supported":["RS256"]}`, srv.URL, srv.URL+"/jwks")
	}))
	defer srv.Close()
	sign := func(kid string) string {
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := jwt.Signed(signer).Claims(map[string]any{"iss": srv.URL, "aud": "aud", "sub": "s", "email": "a@example.com",
			"client_id": "cli", "exp": time.Now().Add(time.Hour).Unix()}).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	ctx := context.Background()
	for _, tt := range []struct {
		name   string
		keys   []jose.JSONWebKey
		usable bool
	}{
		{"empty", []jose.JSONWebKey{}, false},
		{"only an encryption key", []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Use: "enc"}}, false},
		{"only an algorithm the issuer does not sign with", []jose.JSONWebKey{{Key: &ec.PublicKey, KeyID: "k1", Algorithm: "ES256", Use: "sig"}}, false},
		{"only a key type the issuer does not sign with", []jose.JSONWebKey{{Key: &ec.PublicKey, KeyID: "k1"}}, false},
		{"a key that names no algorithm", []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1"}}, true},
	} {
		v := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud"})
		published.Store([]jose.JSONWebKey{good})
		if err := v.discover(ctx); err != nil {
			t.Fatal(err)
		}
		published.Store(tt.keys)
		k := v.keys.Load()
		k.fetchedAt = k.fetchedAt.Add(-refetchEvery - time.Second)
		_, _ = v.Verify(ctx, sign("unknown"))
		if failed := !k.failedAt.IsZero(); failed == tt.usable {
			t.Errorf("%s: counted as a failed fetch: %v", tt.name, failed)
		}
		if _, err := v.Verify(ctx, sign("k1")); err != nil {
			t.Errorf("%s: a token that worked before: %v", tt.name, err)
		}
		if err := NewVerifier(config.OIDC{Issuer: srv.URL, Audience: "aud"}).discover(ctx); (err == nil) != tt.usable {
			t.Errorf("%s, at the start: %v", tt.name, err)
		}
	}
}
