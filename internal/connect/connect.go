// Package connect holds the connector's building blocks: the connect.yaml format, database tokens
// from a browser login or a token file, and the per-user service that runs the connector.
package connect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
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
}

// TokenStore keeps the refresh token between runs.
type TokenStore interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
}

// KeychainService is the OS keychain service the refresh tokens are kept under.
const KeychainService = "chauth"

// TokenStoreEnv set to "file" keeps refresh tokens in files only, for hosts whose keyring is
// missing or hangs without D-Bus.
const TokenStoreEnv = "CHAUTH_TOKEN_STORE"

// Keychain stores tokens in the OS keychain (macOS Keychain, Secret Service on Linux), and in a
// file under Dir when the keychain fails, as on a headless VM without an unlocked Secret Service.
type Keychain struct {
	// Dir holds the fallback files; empty is <user config dir>/chauth/tokens.
	Dir string
	// Log gets the fallback warning, once per process; nil is slog.Default().
	Log  *slog.Logger
	ring keyringAPI
}

type keyringAPI interface {
	Get(service, user string) (string, error)
	Set(service, user, password string) error
	Delete(service, user string) error
}

type osKeyring struct{}

func (osKeyring) Get(service, user string) (string, error) { return keyring.Get(service, user) }
func (osKeyring) Set(service, user, password string) error {
	return keyring.Set(service, user, password)
}
func (osKeyring) Delete(service, user string) error { return keyring.Delete(service, user) }

var fallbackWarned sync.Once

func (k Keychain) keyring() keyringAPI {
	if os.Getenv(TokenStoreEnv) == "file" {
		return nil
	}
	if k.ring == nil {
		return osKeyring{}
	}
	return k.ring
}

func (k Keychain) path(key string) (string, error) {
	dir := k.Dir
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "chauth", "tokens")
	}
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(dir, hex.EncodeToString(sum[:])), nil
}

func (k Keychain) Get(key string) (string, error) {
	if r := k.keyring(); r != nil {
		if v, err := r.Get(KeychainService, key); err == nil {
			return v, nil
		}
	}
	path, err := k.path(key)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", keyring.ErrNotFound
	}
	return string(b), err
}

func (k Keychain) Set(key, value string) error {
	r := k.keyring()
	var ringErr error
	if r != nil {
		if ringErr = r.Set(KeychainService, key, value); ringErr == nil {
			return nil
		}
	}
	path, err := k.path(key)
	if err == nil {
		err = writeFileAtomic(path, []byte(value))
	}
	if err != nil {
		return errors.Join(ringErr, err)
	}
	if r != nil {
		fallbackWarned.Do(func() {
			log := k.Log
			if log == nil {
				log = slog.Default()
			}
			log.Warn("no unlocked keychain; refresh token stored in "+path, "error", ringErr)
		})
	}
	return nil
}

// Delete clears both stores. A keyring error is dropped when the file held the token, since a
// keyring that cannot be unlocked is why the file exists.
func (k Keychain) Delete(key string) error {
	var ringErr error
	if r := k.keyring(); r != nil {
		if err := r.Delete(KeychainService, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			ringErr = err
		}
	}
	path, err := k.path(key)
	if err != nil {
		return errors.Join(ringErr, err)
	}
	switch err := os.Remove(path); {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist):
		return ringErr
	default:
		return errors.Join(ringErr, err)
	}
}

// writeFileAtomic writes data to path as 0600 in a 0700 directory, through a rename so a reader
// never sees half a token.
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Connector gets database tokens through a browser login and keeps them fresh with the refresh token.
type Connector struct {
	opts Options
	log  *slog.Logger

	mu        sync.Mutex
	disc      *discovery
	access    string
	accessExp time.Time
	refreshed string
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
	if err := c.opts.Store.Delete(c.opts.StoreKey); err != nil {
		c.log.Warn("could not clear the stored refresh token", "error", err)
	}
	_, err := c.Token(ctx)
	return err
}

// ErrLoginRequired is returned by TokenWithoutLogin when only a browser login could give a token.
var ErrLoginRequired = errors.New("browser login required")

// Token returns a database token valid for at least accessMargin, refreshing or logging in as needed.
func (c *Connector) Token(ctx context.Context) (string, error) { return c.token(ctx, true) }

// TokenWithoutLogin is Token without the browser login: it uses the cached or refreshed token only.
func (c *Connector) TokenWithoutLogin(ctx context.Context) (string, error) {
	return c.token(ctx, false)
}

func (c *Connector) token(ctx context.Context, interactive bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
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
		if tok, err = c.login(ctx, c.disc); err != nil {
			return "", err
		}
	}
	c.access = tok.AccessToken
	c.accessExp = accessExpiry(tok, time.Now())
	if tok.RefreshToken != "" {
		c.refreshed = tok.RefreshToken
		if err := c.opts.Store.Set(c.opts.StoreKey, tok.RefreshToken); err != nil {
			c.log.Warn("could not save the refresh token; you will log in again next run", "error", err)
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
