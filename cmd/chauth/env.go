package main

import (
	"cmp"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/LucStr/chauth/internal/chconnect"
	"github.com/LucStr/chauth/internal/connect"
)

// defaultAPIPort is serve's default HTTPS port, used when `env add` names a host without one.
const defaultAPIPort = "8443"

const envUsage = "usage: chauth env add <name> <host[:port]> [--ca file] [--write] [--no-login] [--force] | list | remove <name>"

// envCmd runs `chauth env add|list|remove`, which edit connect.yaml.
func envCmd(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", envUsage)
	}
	fs := flag.NewFlagSet("env "+args[0], flag.ExitOnError)
	path := fs.String("config", "", "connect.yaml (default $CHAUTH_CONFIG, else the user config directory)")
	ca := fs.String("ca", "", "env add: PEM file with the CA that signed the server's certificate")
	write := fs.Bool("write", false, "env add: ask for write consent on every database instead of read")
	noLogin := fs.Bool("no-login", false, "env add: do not log in now")
	force := fs.Bool("force", false, "env add: replace an environment whose issuer or token source changed")
	pos := parseInterspersed(fs, args[1:])
	cfgPath := configPath(*path)
	f, err := connect.LoadFile(cfgPath)
	if err != nil {
		return err
	}
	switch args[0] {
	case "add":
		if len(pos) != 2 {
			return fmt.Errorf("%s", envUsage)
		}
		// connect and the service run from other directories, so a relative CA path would not resolve there.
		if *ca != "" {
			if *ca, err = filepath.Abs(*ca); err != nil {
				return err
			}
		}
		return envAdd(f, cfgPath, pos[0], pos[1], *ca, connect.AddOptions{CA: *ca, Write: *write, Force: *force}, !*noLogin)
	case "list":
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "NAME\tSERVER\tTOKEN")
		for _, name := range f.EnvNames() {
			e := f.Environments[name]
			if e == nil {
				continue
			}
			tok := "browser " + e.Token.Issuer
			if e.Token.File != "" {
				tok = "file " + e.Token.File
			}
			fmt.Fprintf(w, "%s\t%s\t%s\n", name, e.Server, tok)
		}
		return w.Flush()
	case "remove":
		if len(pos) != 1 || f.Environments[pos[0]] == nil {
			return fmt.Errorf("usage: chauth env remove <name>; environments: %s", strings.Join(f.EnvNames(), ", "))
		}
		t := f.Environments[pos[0]].Token
		f.RemoveEnv(pos[0])
		if err := f.Save(cfgPath); err != nil {
			return err
		}
		forgetLogin(pos[0], t)
		return nil
	default:
		return fmt.Errorf("%s", envUsage)
	}
}

func envAdd(f *connect.File, cfgPath, name, host, ca string, o connect.AddOptions, login bool) error {
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, defaultAPIPort)
	}
	d, err := chconnect.FetchDiscovery(context.Background(), cmp.Or(ca, f.ServerCA), "https://"+host)
	if err != nil {
		return err
	}
	old := f.Environments[name]
	if err := connect.AddEnv(f, name, d, o); err != nil {
		return err
	}
	if err := f.Save(cfgPath); err != nil {
		return err
	}
	// The stored refresh token keeps its old grant, so a replaced environment must log in afresh.
	if old != nil {
		forgetLogin(name, old.Token)
	}
	fmt.Printf("environment %s → %s and %s, issuer %s, written to %s\n", name, d.Native, d.HTTP, d.Issuer, cfgPath)
	if !login {
		return nil
	}
	f, err = loadConnect(cfgPath)
	if err != nil {
		return err
	}
	return runLogin(context.Background(), f, name, newLog())
}

func forgetLogin(name string, t connect.TokenConfig) {
	if t.Login == "" {
		return
	}
	if err := keychain.Delete(connect.KeychainKey(name, t)); err != nil {
		newLog().Debug("no stored login to forget", "env", name, "error", err)
	}
}

// parseInterspersed lets flags follow positional arguments, as in `env add prod host --write`.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}
