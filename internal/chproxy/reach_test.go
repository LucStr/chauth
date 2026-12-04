package chproxy

import (
	"testing"

	"github.com/LucStr/chauth/internal/chconfig"
	"github.com/LucStr/chauth/internal/rbac"
	"github.com/LucStr/pgauth/pkg/rar"
)

// TestReachOfTableUnderDatabaseRow: database rows no template role can express still let a token's
// table rows through.
func TestReachOfTableUnderDatabaseRow(t *testing.T) {
	in := chconfig.Instance{Name: "main", Databases: []string{"core"}, RoleTemplate: "chauth_{database}_{level}"}
	up := &rbac.Upstream{Grants: []rbac.RoleGrant{{Role: "chauth_core_write", Access: "ALL", Database: "core"}}}
	for _, tt := range []struct {
		name, rows string
		token      rar.Row
		want       rbac.TableGrant
	}{
		{"append-only database", `{identifier: core/*, actions: [append]}`, rar.Row{Identifier: "core/items", Actions: rar.Append}, rbac.TableGrant{Database: "core", Table: "items", Verb: "insert"}},
		{"database minus a table", `{identifier: core/*, actions: [write]}, {identifier: core/secret, actions: []}`, rar.Row{Identifier: "core/items", Actions: rar.Read}, rbac.TableGrant{Database: "core", Table: "items", Verb: "select"}},
	} {
		p, err := rbac.Load([]rbac.File{{Name: "r.yaml", Data: []byte(chRole("r", tt.rows) + binding("r", "r", user("a")))}}, rbac.Instances{"main": {"core"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := reachOf(p, rbac.Who{User: "a"}, in, []rar.Row{tt.token}, up)
		if len(r.tables) != 1 || r.tables[0] != tt.want {
			t.Errorf("%s: tables %v, denied %v, want [%v]", tt.name, r.tables, r.denied, tt.want)
		}
	}
}
