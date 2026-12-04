package rbac

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/LucStr/pgauth/pkg/rar"
)

// Policy is a checked set of roles and bindings, ready to answer access questions.
type Policy struct {
	roles     map[string]*Role
	bindings  []*Binding
	instances Instances
}

// Instances maps each configured instance to the databases served on it, or, as the roles
// allowlist of Compile, to the upstream roles grants may name.
type Instances map[string][]string

var generatedRole = regexp.MustCompile(`^[A-Za-z0-9_]+\.(read|write)$`)

// Compile adds the built-in roles and checks names, role references, and grants against instances
// and the roles allowlist; with nil instances it skips every instance and role check.
func Compile(res *Resources, instances, roles Instances) (*Policy, Errors) {
	var errs Errors
	p := &Policy{roles: map[string]*Role{}}
	for _, r := range builtinRoles(instances) {
		p.roles[r.Name] = r
	}
	for _, r := range res.Roles {
		if prev, ok := p.roles[r.Name]; ok {
			if prev.Builtin {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("%s %s has the name of a built-in role", RoleKind, r.Name)})
			} else {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("duplicate %s %s, first defined at %s", RoleKind, r.Name, prev.Pos)})
			}
			continue
		}
		if r.Name != "" {
			p.roles[r.Name] = r
		}
		if instances == nil {
			continue
		}
		for _, row := range r.Rows {
			db, _, _ := strings.Cut(row.Identifier, "/")
			if row.Identifier != "*" && !servesDatabase(instances, db) {
				errs = append(errs, Error{r.Pos, fmt.Sprintf("row %s names a database no instance serves", row.Identifier)})
			}
		}
		for _, g := range r.Roles {
			if _, ok := instances[g.Instance]; !ok && g.Instance != "" {
				errs = append(errs, Error{g.Pos, fmt.Sprintf("instance %s is not configured", g.Instance)})
			} else if g.Role != "" && g.Instance != "" && !slices.Contains(roles[g.Instance], g.Role) {
				errs = append(errs, Error{g.Pos, fmt.Sprintf("role %s is not in instance %s's roles allowlist", g.Role, g.Instance)})
			}
		}
	}
	seen := map[string]*Binding{}
	for _, b := range res.Bindings {
		if prev, ok := seen[b.Name]; ok && b.Name != "" {
			errs = append(errs, Error{b.Pos, fmt.Sprintf("duplicate %s %s, first defined at %s", BindingKind, b.Name, prev.Pos)})
			continue
		}
		seen[b.Name] = b
		if b.RoleRef != "" && p.roles[b.RoleRef] == nil && (instances != nil || !generatedRole.MatchString(b.RoleRef)) {
			errs = append(errs, Error{b.RoleRefPos, fmt.Sprintf("roleRef %s names no %s", b.RoleRef, RoleKind)})
		}
		p.bindings = append(p.bindings, b)
	}
	if len(errs) > 0 {
		return nil, errs
	}
	p.instances = instances
	return p, nil
}

func servesDatabase(instances Instances, db string) bool {
	for _, dbs := range instances {
		if slices.Contains(dbs, db) {
			return true
		}
	}
	return false
}

// builtinRoles are "<db>.read" and "<db>.write" for every configured database; their rows, like
// every row, apply on each instance serving that database, so the name carries no instance.
func builtinRoles(instances Instances) []*Role {
	var dbs []string
	for _, served := range instances {
		for _, db := range served {
			if !slices.Contains(dbs, db) {
				dbs = append(dbs, db)
			}
		}
	}
	sort.Strings(dbs)
	var out []*Role
	for _, db := range dbs {
		for _, lv := range []Level{Read, Write} {
			actions := rar.Read
			if lv == Write {
				actions = rar.Write
			}
			out = append(out, &Role{
				Name:    fmt.Sprintf("%s.%s", db, lv),
				Rows:    []rar.Row{{Identifier: db + "/*", Actions: actions}},
				Builtin: true,
			})
		}
	}
	return out
}

// Who is the holder a binding is matched against.
type Who struct {
	User   string
	Groups []string
	// FoldUser compares User subjects case-insensitively (Unicode simple case folding).
	FoldUser bool
}

func (b *Binding) matches(who Who) bool {
	for _, s := range b.Subjects {
		switch {
		case s.Kind == "Group" && slices.Contains(who.Groups, s.Name):
			return true
		case s.Kind != "User" || who.User == "":
		case s.Name == who.User, who.FoldUser && strings.EqualFold(s.Name, who.User):
			return true
		}
	}
	return false
}

// Size reports the number of user-defined roles and bindings, for logs.
func (p *Policy) Size() (roles, bindings int) {
	for _, r := range p.roles {
		if !r.Builtin {
			roles++
		}
	}
	return roles, len(p.bindings)
}

// Granted is what one holder's bindings give on one instance, before the token narrows it.
type Granted struct {
	// Rows are the union of the bindings' rows.
	Rows []rar.Row
	// Roles are the named-role grants on the instance, in file order.
	Roles []NamedRole
	// Bindings are the bindings that give anything on the instance, in file order.
	Bindings []string
}

// Grants returns what who's bindings give on instance: their rows combined by union, and the named
// roles of that instance.
func (p *Policy) Grants(who Who, instance string) Granted {
	var out Granted
	var sets [][]rar.Row
	for _, b := range p.bindings {
		role := p.roles[b.RoleRef]
		if role == nil || !b.matches(who) {
			continue
		}
		used := false
		for _, db := range p.instances[instance] {
			if !rar.Resolve(role.Rows).Database(db).Empty() {
				used = true
				break
			}
		}
		if used {
			sets = append(sets, role.Rows)
		}
		for _, g := range role.Roles {
			if g.Instance == instance {
				out.Roles = append(out.Roles, g)
				used = true
			}
		}
		if used {
			out.Bindings = append(out.Bindings, b.Name)
		}
	}
	out.Rows = rar.Union(sets...)
	return out
}
