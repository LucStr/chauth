// Package config holds the configuration blocks shared by serve's config: TLS, OIDC, RBAC,
// durations and the upstream admin credentials.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// DefaultDetailsType is the authorization_details type chauth reads when oidc leaves it unset.
const DefaultDetailsType = "clickhouse"

type TLS struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

type RBAC struct {
	// Dir holds the ChRole / ChRoleBinding YAML; it is reread when it changes.
	Dir            string   `json:"dir"`
	ReloadInterval Duration `json:"reloadInterval"`
}

type OIDC struct {
	Issuer        string `json:"issuer"`
	Audience      string `json:"audience"`
	UsernameClaim string `json:"usernameClaim"`
	// UsernameCaseInsensitive compares User subjects to the username ignoring case; nil means true.
	UsernameCaseInsensitive *bool  `json:"usernameCaseInsensitive"`
	GroupsClaim             string `json:"groupsClaim"`
	// GroupsPrefix is prepended to every group from the token before bindings are matched.
	GroupsPrefix string `json:"groupsPrefix"`
	// DetailsType is the authorization_details row type chauth reads; rows of other types are skipped.
	DetailsType   string `json:"detailsType"`
	ClientIDClaim string `json:"clientIdClaim"`
	// AllowedClients are the clients whose tokens are accepted; serve's config requires at least one.
	AllowedClients []string `json:"allowedClients"`
	// RequireDetailsClients are clients whose tokens must carry authorization_details; others' tokens
	// without the claim reach read at most.
	RequireDetailsClients []string `json:"requireDetailsClients"`
}

type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Duration accepts Go duration strings such as "12h".
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

func (o *OIDC) ApplyDefaults() {
	if o.ClientIDClaim == "" {
		o.ClientIDClaim = "client_id"
	}
	if o.UsernameClaim == "" {
		o.UsernameClaim = "email"
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if o.DetailsType == "" {
		o.DetailsType = DefaultDetailsType
	}
}

func (o OIDC) FoldUsername() bool {
	return o.UsernameCaseInsensitive == nil || *o.UsernameCaseInsensitive
}

// CheckIssuerURL wants https for an address of the token issuer; plain http only on this machine.
func CheckIssuerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return errors.New("must be an https:// URL")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "https" || u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback()) {
		return nil
	}
	return fmt.Errorf("%s://%s must use https", u.Scheme, u.Host)
}

func (r *RBAC) ApplyDefaults() {
	if r.ReloadInterval == 0 {
		r.ReloadInterval = Duration(10 * time.Second)
	}
}

// ReadCredentials reads a JSON file {"username": ..., "password": ...}.
func ReadCredentials(path string) (Credentials, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Credentials{}, err
	}
	var c Credentials
	if err := json.Unmarshal(b, &c); err != nil {
		return Credentials{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Username == "" || c.Password == "" {
		return Credentials{}, fmt.Errorf("%s needs username and password", path)
	}
	return c, nil
}
