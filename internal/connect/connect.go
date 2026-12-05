// Package connect holds the connector's building blocks: the connect.yaml format, database tokens
// from a browser login or a token file, and the per-user service that runs the connector.
package connect

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zalando/go-keyring"
)

// TokenSource hands out a database token for one connection or request.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

type Options struct {
	Issuer   string
	ClientID string
	// Resource is sent as the RFC 8707 resource parameter and becomes the token's audience.
	Resource string
	Scope    string
	// AuthorizationDetails is the RFC 9396 authorization_details parameter, JSON; empty sends none.
	AuthorizationDetails string
	// CallbackPort is the loopback port of the login redirect; 0 picks a free one (RFC 8252).
	CallbackPort int
	// OpenBrowser opens the login URL; the URL is also logged in case it fails.
	OpenBrowser func(url string) error
	Store       TokenStore
	// StoreKey names the refresh token in Store.
	StoreKey string
	// MemoryOnlyWarning is logged once when Store refuses the refresh token; empty is connect's.
	MemoryOnlyWarning string
}

// ConnectMemoryOnly is the warning of a long-running connector whose keychain keeps nothing.
const ConnectMemoryOnly = "no unlocked keychain; token kept in memory only, you will log in again when chauth connect restarts"

// TokenStore keeps the refresh token between runs.
type TokenStore interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
}

// KeychainService is the OS keychain service the refresh tokens are kept under.
const KeychainService = "chauth"

// Keychain stores tokens in the OS keychain (macOS Keychain, Secret Service on Linux).
type Keychain struct{}

func (Keychain) Get(key string) (string, error) { return keyring.Get(KeychainService, key) }
func (Keychain) Set(key, value string) error    { return keyring.Set(KeychainService, key, value) }
func (Keychain) Delete(key string) error {
	if err := keyring.Delete(KeychainService, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}

// Connector gets database tokens through a browser login and keeps them fresh with the refresh token.
type Connector struct {
	opts Options
	log  *slog.Logger

	mu        sync.Mutex
	disc      *discovery
	access    string
	accessExp time.Time
	// refreshed is the latest refresh token; without a working Store it is the only copy.
	refreshed   string
	storeWarned bool
	// loggingIn is read without mu: a browser login holds mu for minutes.
	loggingIn atomic.Bool
}

// accessMargin is how long a cached access token must still be valid; serve checks it only at connect.
const accessMargin = 30 * time.Second

func New(opts Options, log *slog.Logger) *Connector {
	return &Connector{opts: opts, log: log}
}

// Login runs the browser login now, ignoring any stored refresh token, and keeps its tokens.
func (c *Connector) Login(ctx context.Context) error {
	c.mu.Lock()
	c.access, c.refreshed = "", ""
	c.mu.Unlock()
	// A store that cannot delete cannot keep the new token either; Set's failure is the one warning.
	_ = c.opts.Store.Delete(c.opts.StoreKey)
	_, err := c.Token(ctx)
	return err
}

// ErrLoginRequired is returned by TokenWithoutLogin when only a browser login could give a token.
var ErrLoginRequired = errors.New("browser login required")

// ErrLoginInProgress is returned by TokenWithoutLogin while a browser login is running.
var ErrLoginInProgress = errors.New("browser login in progress")

// Token returns a database token valid for at least accessMargin, refreshing or logging in as needed.
func (c *Connector) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token(ctx, true)
}

// TokenWithoutLogin is Token without the browser login: it uses the cached or refreshed token only,
// and polls for mu so a Token that turns into a browser login while it waits sends it away at once.
func (c *Connector) TokenWithoutLogin(ctx context.Context) (string, error) {
	for !c.mu.TryLock() {
		if c.loggingIn.Load() {
			return "", ErrLoginInProgress
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer c.mu.Unlock()
	return c.token(ctx, false)
}

// token needs c.mu held.
func (c *Connector) token(ctx context.Context, interactive bool) (string, error) {
	if c.access != "" && time.Until(c.accessExp) > accessMargin {
		return c.access, nil
	}
	if c.disc == nil {
		d, err := discover(ctx, c.opts.Issuer)
		if err != nil {
			return "", err
		}
		c.disc = d
	}
	refreshToken := c.refreshed
	if refreshToken == "" {
		refreshToken, _ = c.opts.Store.Get(c.opts.StoreKey)
	}
	var tok *tokenResponse
	var err error
	if refreshToken != "" {
		tok, err = c.refresh(ctx, c.disc, refreshToken)
		if err != nil {
			c.log.Info("refresh failed", "error", err, "browser_login", interactive)
		}
	}
	if tok == nil {
		if !interactive {
			return "", ErrLoginRequired
		}
		c.loggingIn.Store(true)
		tok, err = c.login(ctx, c.disc)
		c.loggingIn.Store(false)
		if err != nil {
			return "", err
		}
	}
	c.access = tok.AccessToken
	c.accessExp = accessExpiry(tok, time.Now())
	if tok.RefreshToken != "" {
		c.refreshed = tok.RefreshToken
		if err := c.opts.Store.Set(c.opts.StoreKey, tok.RefreshToken); err != nil && !c.storeWarned {
			c.storeWarned = true
			c.log.Warn(cmp.Or(c.opts.MemoryOnlyWarning, ConnectMemoryOnly), "error", err)
		}
	}
	return c.access, nil
}

// unknownLifetime is assumed for an access token whose response and claims name no expiry.
const unknownLifetime = time.Minute

// accessExpiry is from expires_in, else from the access token's exp claim, else unknownLifetime from now.
func accessExpiry(tok *tokenResponse, now time.Time) time.Time {
	if tok.ExpiresIn > 0 {
		return now.Add(time.Duration(tok.ExpiresIn) * time.Second)
	}
	if exp, err := expiry(tok.AccessToken); err == nil && !exp.IsZero() {
		return exp
	}
	return now.Add(unknownLifetime)
}
