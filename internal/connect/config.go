package connect

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/LucStr/chauth/internal/chapi"
	"github.com/LucStr/chauth/internal/config"
)

// File is connect.yaml.
type File struct {
	// Listen and ListenHTTP are the local native and HTTP addresses with no default environment.
	Listen       string                `json:"listen,omitempty"`
	ListenHTTP   string                `json:"listenHTTP,omitempty"`
	ServerCA     string                `json:"serverCA,omitempty"`
	CallbackPort *int                  `json:"callbackPort,omitempty"`
	Listeners    []Listener            `json:"listeners,omitempty"`
	Environments map[string]*EnvConfig `json:"environments,omitempty"`
}

// Listener is a local native and/or HTTP address bound to one environment.
type Listener struct {
	Listen     string `json:"listen,omitempty"`
	ListenHTTP string `json:"listenHTTP,omitempty"`
	Env        string `json:"env,omitempty"`
}

type EnvConfig struct {
	// Server is serve's native TLS host:port; HTTPServer its https:// base URL, which also answers its API.
	Server     string      `json:"server"`
	HTTPServer string      `json:"httpServer"`
	ServerCA   string      `json:"serverCA,omitempty"`
	Token      TokenConfig `json:"token"`
}

// TokenConfig is either a browser login or a file; there is no way to run a command (ADR 0004).
type TokenConfig struct {
	Login    string `json:"login,omitempty"`
	Issuer   string `json:"issuer,omitempty"`
	ClientID string `json:"clientId,omitempty"`
	Resource string `json:"resource,omitempty"`
	// Scope defaults to LoginScope; authorization details alone pick the database access.
	Scope string `json:"scope,omitempty"`
	// AuthorizationDetails is sent on the authorize request; without it serve gives a token read only.
	AuthorizationDetails json.RawMessage `json:"authorizationDetails,omitempty"`
	File                 string          `json:"file,omitempty"`
	Field                string          `json:"field,omitempty"`
	StatusFile           string          `json:"statusFile,omitempty"`
}

// LoginScope is what a browser login asks for besides its authorization details; the issuer picks
// the audience from the resource parameter.
const LoginScope = "openid offline_access email groups"

// LoadFile reads connect.yaml; a missing file is an empty config.
func LoadFile(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &File{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f File
	if err := yaml.UnmarshalStrict(b, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &f, nil
}

func (f *File) EnvNames() []string {
	names := make([]string, 0, len(f.Environments))
	for n := range f.Environments {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Validate checks that every environment names its native and HTTPS server and one token source,
// and that every listener is bound to an environment and listens on at least one protocol.
func (f *File) Validate() error {
	if len(f.Environments) == 0 {
		return errors.New("no environments; add one under environments: in connect.yaml")
	}
	var errs []error
	for _, name := range f.EnvNames() {
		e := f.Environments[name]
		if name == "" || strings.Contains(name, "/") {
			errs = append(errs, fmt.Errorf("environment %q: name must be non-empty without '/'", name))
		}
		if e == nil {
			errs = append(errs, fmt.Errorf("environment %s is empty", name))
			continue
		}
		if _, _, err := net.SplitHostPort(e.Server); err != nil {
			errs = append(errs, fmt.Errorf("environment %s: server %q must be host:port", name, e.Server))
		}
		if u, err := url.Parse(e.HTTPServer); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, fmt.Errorf("environment %s: httpServer %q must be an https:// URL", name, e.HTTPServer))
		}
		t := e.Token
		switch {
		case t.Login != "" && t.File != "":
			errs = append(errs, fmt.Errorf("environment %s: token has both login and file", name))
		case t.Login == "browser":
			if t.Issuer == "" || t.ClientID == "" {
				errs = append(errs, fmt.Errorf("environment %s: a browser login needs issuer and clientId", name))
			} else if err := config.CheckIssuerURL(t.Issuer); err != nil {
				errs = append(errs, fmt.Errorf("environment %s: token.issuer: %w", name, err))
			}
			var rows []json.RawMessage
			if t.AuthorizationDetails != nil && (json.Unmarshal(t.AuthorizationDetails, &rows) != nil || rows == nil) {
				errs = append(errs, fmt.Errorf("environment %s: token.authorizationDetails must be a list", name))
			}
		case t.Login != "":
			errs = append(errs, fmt.Errorf("environment %s: token.login must be browser, got %s", name, t.Login))
		case t.File == "":
			errs = append(errs, fmt.Errorf("environment %s: token needs login: browser or a file", name))
		}
	}
	for name, addr := range map[string]string{"listen": f.Listen, "listenHTTP": f.ListenHTTP} {
		if _, _, err := net.SplitHostPort(addr); addr != "" && err != nil {
			errs = append(errs, fmt.Errorf("%s %q must be host:port", name, addr))
		}
	}
	for i, l := range f.Listeners {
		if f.Environments[l.Env] == nil {
			errs = append(errs, fmt.Errorf("listeners[%d]: no environment %q", i, l.Env))
		}
		if l.Listen == "" && l.ListenHTTP == "" {
			errs = append(errs, fmt.Errorf("listeners[%d]: needs listen, listenHTTP or both", i))
		}
		for _, addr := range []string{l.Listen, l.ListenHTTP} {
			if _, _, err := net.SplitHostPort(addr); addr != "" && err != nil {
				errs = append(errs, fmt.Errorf("listeners[%d]: %q must be host:port", i, addr))
			}
		}
	}
	return errors.Join(errs...)
}

// KeychainKey names an environment's refresh token in the OS keychain.
func KeychainKey(name string, t TokenConfig) string {
	key := "env/" + name + " " + t.Issuer + " " + t.ClientID
	if t.AuthorizationDetails != nil {
		// A refresh token keeps the scope and details of its grant, so changing either needs a new login.
		sum := sha256.Sum256([]byte(t.Scope + "\x00" + string(t.AuthorizationDetails)))
		key += " " + hex.EncodeToString(sum[:4])
	}
	return key
}

// Save writes connect.yaml through a temporary file, readable by the owner only.
func (f *File) Save(path string) error {
	b, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".connect-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// AddOptions are the flags of `chauth env add`.
type AddOptions struct {
	CA    string
	Write bool
	Force bool
}

// AddEnv writes environment name from serve's discovery as a browser login with one consent row on
// every database; an environment whose token source or issuer would change is refused without Force.
func AddEnv(f *File, name string, d *chapi.Discovery, o AddOptions) error {
	if name == "" || strings.Contains(name, "/") {
		return fmt.Errorf("environment name %q must be non-empty without '/'", name)
	}
	if d.CLIClientID == "" || d.Issuer == "" || d.Native == "" || d.HTTP == "" {
		return errors.New("the server's discovery has no cli_client_id, issuer, native or http address; ask whoever runs chauth to set cliClientId, or write connect.yaml by hand")
	}
	if old := f.Environments[name]; old != nil && !o.Force {
		switch {
		case old.Token.File != "":
			return fmt.Errorf("environment %s reads its token from %s; use --force to switch it to a browser login", name, old.Token.File)
		case old.Token.Issuer != d.Issuer:
			return fmt.Errorf("environment %s is pinned to issuer %s but the server now names %s; use --force if that is expected", name, old.Token.Issuer, d.Issuer)
		}
	}
	e := &EnvConfig{
		Server: d.Native, HTTPServer: d.HTTP, ServerCA: o.CA,
		Token: TokenConfig{Login: "browser", Issuer: d.Issuer, ClientID: d.CLIClientID, Resource: d.Audience, AuthorizationDetails: json.RawMessage(BuildAuthorizationDetails(d, o.Write))},
	}
	if err := (&File{Environments: map[string]*EnvConfig{name: e}}).Validate(); err != nil {
		return fmt.Errorf("the server's discovery: %w", err)
	}
	if f.Environments == nil {
		f.Environments = map[string]*EnvConfig{}
	}
	f.Environments[name] = e
	return nil
}

// RemoveEnv drops environment name and the listeners bound to it.
func (f *File) RemoveEnv(name string) {
	delete(f.Environments, name)
	f.Listeners = slices.DeleteFunc(f.Listeners, func(l Listener) bool { return l.Env == name })
}

// BuildAuthorizationDetails is the authorization_details a login asks for: one row on every database
// of d's audience, read or write.
func BuildAuthorizationDetails(d *chapi.Discovery, write bool) string {
	typ, action := cmp.Or(d.DetailsType, "clickhouse"), "read"
	if write {
		action = "write"
	}
	b, _ := json.Marshal([]map[string]any{{"type": typ, "locations": []string{d.Audience}, "identifier": "*", "actions": []string{action}}})
	return string(b)
}
