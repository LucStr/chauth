package rbac

import (
	"slices"
	"strings"

	"github.com/LucStr/pgauth/pkg/rar"
)

// Access is what one token reaches on one database: Level through the database's template role,
// plus Tables granted directly beyond it.
type Access struct {
	Level  Level
	Tables []TableGrant
}

// Empty reports whether a reaches nothing.
func (a Access) Empty() bool { return a.Level == None && len(a.Tables) == 0 }

// Max is the highest level a reaches, through its role or any table verb.
func (a Access) Max() Level {
	level := a.Level
	for _, t := range a.Tables {
		level = max(level, VerbLevel(t.Verb))
	}
	return level
}

// TableGrant is one verb (select, insert, update, delete) on one table.
type TableGrant struct {
	Database, Table, Verb string
}

var verbPrivileges = map[string]string{"select": "SELECT", "insert": "INSERT", "update": "ALTER UPDATE", "delete": "ALTER DELETE"}

// Privilege is the ClickHouse privilege of g's verb.
func (g TableGrant) Privilege() string { return verbPrivileges[g.Verb] }

// VerbLevel is the level a table verb needs: read for select, write for the rest.
func VerbLevel(verb string) Level {
	if verb == "select" {
		return Read
	}
	return Write
}

// Effective intersects levels (bindings, the read-only cap, the token) on db and maps the result
// to a template-role level and direct table grants.
func Effective(levels [][]rar.Row, db string) Access {
	var out Access
	for _, g := range rar.Compile(rar.ClickHouse, rar.Resolve(levels...).Database(db)) {
		if g.Identifier == db+"/*" {
			out.Level = Read
			if g.Actions == rar.Write {
				out.Level = Write
			}
			continue
		}
		_, table, _ := strings.Cut(g.Identifier, "/")
		for _, p := range g.Privileges {
			for verb, priv := range verbPrivileges {
				if priv == p {
					out.Tables = append(out.Tables, TableGrant{db, table, verb})
				}
			}
		}
	}
	return out
}

// ReadOnlyCap is a level that keeps everything but write on the read-only databases dbs.
func ReadOnlyCap(dbs []string) []rar.Row {
	out := []rar.Row{{Identifier: "*", Actions: rar.Write}}
	for _, db := range dbs {
		out = append(out, rar.Row{Identifier: db + "/*", Actions: rar.Read})
	}
	return out
}

// RoleAllowed reports whether token lets a named role at level through: a named role may reach any
// table, so the token must grant that level on every table, a fresh one included.
func RoleAllowed(token []rar.Row, level Level) bool {
	actions := rar.Read
	if level == Write {
		actions = rar.Write
	}
	return rar.Covers(token, []rar.Row{{Identifier: "*", Actions: actions}}) == nil
}

// RoleGrant is one row of system.grants for an upstream role; empty Database or Table mean any.
type RoleGrant struct {
	Role, Access, Database, Table string
	// Column marks a column-level grant, which never covers a whole table.
	Column, PartialRevoke bool
}

// verbAccess are the access types that hold a verb's privilege, the privilege itself first.
var verbAccess = map[string][]string{
	"select": {"SELECT", "ALL"},
	"insert": {"INSERT", "ALL"},
	"update": {"ALTER UPDATE", "ALTER TABLE", "ALTER", "ALL"},
	"delete": {"ALTER DELETE", "ALTER TABLE", "ALTER", "ALL"},
}

// Covers reports whether role's own grants hold verb on db.table. Any partial revoke of the verb
// counts as not holding it anywhere, since system.grants shows prefix revokes (review_*.*, sec*) by
// their prefix only; so do column-level grants and roles granted to role.
func Covers(grants []RoleGrant, role string, g TableGrant) bool {
	access, covered := verbAccess[g.Verb], false
	for _, r := range grants {
		if r.Role != role || !slices.Contains(access, r.Access) {
			continue
		}
		if r.PartialRevoke {
			return false
		}
		if r.Database == "" || r.Database == g.Database {
			covered = covered || r.Table == "" || r.Table == g.Table && !r.Column
		}
	}
	return covered
}

// Upstream is what chauth reads from an instance to bound direct table grants.
type Upstream struct {
	Grants []RoleGrant
	// RowPolicyDatabases have a row policy on some table or on the whole database; a direct grant
	// would bypass a policy aimed at the binding's role, so they get no table intent.
	RowPolicyDatabases []string
}

// Holds reports whether a direct grant of g stays within what role reaches; nil u holds nothing.
func (u *Upstream) Holds(role string, g TableGrant) bool {
	return u != nil && !slices.Contains(u.RowPolicyDatabases, g.Database) && Covers(u.Grants, role, g)
}
