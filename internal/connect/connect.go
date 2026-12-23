// Package connect holds the connector's building blocks: the connect.yaml format, database tokens
// from a browser login or a token file, and the per-user service that runs the connector.
package connect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
	// saved is the refresh token Store holds as far as this process knows. unsaved is a newer one that
	// Store refused, so this is its only copy.
	saved, unsaved string
	// known is false until saved was read from or written to Store.
	known       bool
	storeWarned bool
	// loggingIn is read without mu: a browser login holds mu for minutes.
	loggingIn atomic.Bool
}

// accessMargin is how long a cached access token must still be valid; serve checks it only at connect.
const accessMargin = 30 * time.Second

func New(opts Options, log *slog.Logger) *Connector {
	return &Connector{opts: opts, log: log}
}

// Login runs the browser login now. It never uses the stored token, which stays until the new one
// replaces it.
func (c *Connector) Login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Only notes what is stored: should saving fail, the old login there must not count as a change.
	c.observe()
	return c.browserLogin(ctx)
}

// ErrLoginRequired is returned by TokenWithoutLogin when only a browser login could give a token.
var ErrLoginRequired = errors.New("browser login required")

// ErrLoginInProgress is returned by TokenWithoutLogin while a browser login is running.
var ErrLoginInProgress = errors.New("browser login in progress")

// ErrRefreshUnavailable means the stored login could not be refreshed for now; a later try may work.
var ErrRefreshUnavailable = errors.New("the stored login cannot be refreshed right now")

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
	// Another round follows when another process changed the stored token during a refresh.
	for round := 0; ; round++ {
		if round == 3 {
			return "", fmt.Errorf("%w: other processes keep changing it", ErrRefreshUnavailable)
		}
		c.observe()
		refreshToken := cmp.Or(c.unsaved, c.saved)
		if refreshToken == "" {
			break
		}
		var tok *tokenResponse
		err := c.discover(ctx)
		if err == nil {
			tok, err = c.refresh(ctx, c.disc, refreshToken)
		}
		if errors.Is(err, errInvalidGrant) {
			if c.observe() {
				continue
			}
			c.log.Info("the stored login is no longer valid", "error", err)
			break
		}
		if err != nil {
			return "", fmt.Errorf("%w: %w; if this persists, run `chauth login <env>`", ErrRefreshUnavailable, err)
		}
		if !c.observe() {
			c.keep(tok)
			return c.access, nil
		}
	}
	if !interactive {
		return "", ErrLoginRequired
	}
	if err := c.browserLogin(ctx); err != nil {
		return "", err
	}
	return c.access, nil
}

// observe reads Store, which decides: another process may have logged in again, refreshed or logged
// out. A change drops this process's tokens. A keychain that cannot be read says nothing.
func (c *Connector) observe() (changed bool) {
	stored, err := c.opts.Store.Get(c.opts.StoreKey)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return false
	}
	first := !c.known
	c.known = true
	if first && c.access != "" {
		// A login was made before the store could be read; it is the newer one, so it goes there now.
		c.saved = stored
		_ = c.save(c.unsaved) // unsaved stays in memory; the next refresh tries again
		return false
	}
	if stored == c.saved {
		return false
	}
	c.access, c.saved, c.unsaved = "", stored, ""
	return true
}

// keep takes over tok, the answer to a refresh; an issuer may leave the refresh token as it was.
func (c *Connector) keep(tok *tokenResponse) {
	c.access, c.accessExp = tok.AccessToken, accessExpiry(tok, time.Now())
	if refreshToken := cmp.Or(tok.RefreshToken, c.unsaved); refreshToken != "" {
		_ = c.save(refreshToken) // save warns, and the token stays in memory
	}
}

// save puts the refresh token into Store; "" forgets the one there. When that fails, saved stays what
// Store held, so that a change there is still seen.
func (c *Connector) save(refreshToken string) error {
	if refreshToken == "" {
		if c.saved != "" {
			if err := c.opts.Store.Delete(c.opts.StoreKey); err != nil {
				return err
			}
		}
	} else if err := c.opts.Store.Set(c.opts.StoreKey, refreshToken); err != nil {
		c.unsaved = refreshToken
		if !c.storeWarned {
			c.storeWarned = true
			c.log.Warn(cmp.Or(c.opts.MemoryOnlyWarning, ConnectMemoryOnly), "error", err)
		}
		return err
	} else {
		c.known = true
	}
	c.saved, c.unsaved = refreshToken, ""
	return nil
}

func (c *Connector) browserLogin(ctx context.Context) error {
	if err := c.discover(ctx); err != nil {
		return err
	}
	c.loggingIn.Store(true)
	defer c.loggingIn.Store(false)
	tok, err := c.login(ctx, c.disc)
	if err != nil {
		return err
	}
	if tok.RefreshToken == "" {
		// The stored token is the previous login's and would bring it back.
		if err := c.save(""); err != nil {
			return fmt.Errorf("cannot forget the previous login: %w", err)
		}
	}
	c.keep(tok)
	return nil
}

func (c *Connector) discover(ctx context.Context) error {
	if c.disc != nil {
		return nil
	}
	d, err := discover(ctx, c.opts.Issuer)
	if err != nil {
		return err
	}
	c.disc = d
	return nil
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
