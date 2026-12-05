package rbac

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/LucStr/pgauth/pkg/rar"
)

const audience = "https://clickhouse.example.test"

func claimRows(t *testing.T, claim string) []rar.Row {
	t.Helper()
	var raw []byte
	if claim != "" {
		raw = []byte(claim)
	}
	rows, err := rar.Parse(rar.ClickHouse, audience, raw)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func claim(rows ...string) string {
	for i, r := range rows {
		rows[i] = `{"type":"clickhouse","locations":["` + audience + `"],` + r + `}`
	}
	return "[" + strings.Join(rows, ",") + "]"
}

func configRows(t *testing.T, s string) []rar.Row {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	var wire []struct {
		Identifier string   `json:"identifier"`
		Actions    []string `json:"actions"`
	}
	if err := dec.Decode(&wire); err != nil {
		t.Fatal(err)
	}
	rows := []rar.Row{}
	for _, w := range wire {
		row, err := rar.ClickHouse.NewRow(w.Identifier, w.Actions)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if err := rar.Check(rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func describe(a Access) string {
	s := a.Level.String()
	for _, g := range a.Tables {
		s += " " + g.Table + ":" + g.Verb
	}
	return s
}

func TestEffective(t *testing.T) {
	const (
		write = `[{"identifier":"*","actions":["write"]}]`
		read  = `[{"identifier":"core/*","actions":["read"]}]`
	)
	tests := []struct {
		name, bindings, claim string // claim "" is a token without the claim
		readOnly              []string
		want                  string // "<level> <table:verb>..."
	}{
		{"no claim caps write bindings at read", write, "", nil, "read"},
		{"no claim keeps read bindings", read, "", nil, "read"},
		{"empty claim denies", write, "[]", nil, "none"},
		{"star write writes", write, claim(`"identifier":"*","actions":["write"]`), nil, "write"},
		{"database row beats star", write, claim(`"identifier":"*","actions":["read"]`, `"identifier":"core/*","actions":["write"]`), nil, "write"},
		{"details never raise the bindings", read, claim(`"identifier":"core/*","actions":["write"]`), nil, "read"},
		{"other database only denies", write, claim(`"identifier":"otel/*","actions":["write"]`), nil, "none"},
		{"database read plus one table modify", write, claim(`"identifier":"core/*","actions":["read"]`, `"identifier":"core/items","actions":["modify"]`), nil, "read items:update"},
		{"tables only", write, claim(`"identifier":"core/items","actions":["remove"]`, `"identifier":"core/big","actions":["append"]`), nil, "none big:insert items:select items:delete"},
		{"table rows over read bindings drop to select", read, claim(`"identifier":"core/items","actions":["write"]`), nil, "none items:select"},
		{"an excluded table lowers the database to tables", write, claim(`"identifier":"core/*","actions":["write"]`, `"identifier":"core/secret","actions":[]`), nil, "none"},
		{"read-only database caps write", write, claim(`"identifier":"*","actions":["write"]`), []string{"core"}, "read"},
		{"read-only database caps table rows", write, claim(`"identifier":"core/items","actions":["write"]`), []string{"core"}, "none items:select"},
		{"table bindings reach that table only", `[{"identifier":"core/items","actions":["read"]}]`, claim(`"identifier":"*","actions":["write"]`), nil, "none items:select"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			levels := [][]rar.Row{configRows(t, tt.bindings), ReadOnlyCap(tt.readOnly), claimRows(t, tt.claim)}
			if got := describe(Effective(levels, "core")); got != tt.want {
				t.Fatalf("Effective = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRoleAllowed(t *testing.T) {
	tests := []struct {
		name, claim string
		level       Level
		want        bool
	}{
		{"star read lets a read role through", claim(`"identifier":"*","actions":["read"]`), Read, true},
		{"no claim lets a read role through", "", Read, true},
		{"star read keeps a write role out", claim(`"identifier":"*","actions":["read"]`), Write, false},
		{"star write lets a write role through", claim(`"identifier":"*","actions":["write"]`), Write, true},
		{"one table keeps it out", claim(`"identifier":"core/items","actions":["read"]`), Read, false},
		{"a database keeps it out", claim(`"identifier":"core/*","actions":["write"]`), Read, false},
		{"an exclusion keeps it out", claim(`"identifier":"*","actions":["read"]`, `"identifier":"core/secret","actions":[]`), Read, false},
		{"empty claim keeps it out", "[]", Read, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RoleAllowed(claimRows(t, tt.claim), tt.level); got != tt.want {
				t.Fatalf("RoleAllowed = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestCompileVectors runs pgauth's clickhouse compile vectors through Effective's verb mapping.
func TestCompileVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/rar-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Compile []struct {
			Name, Engine, DB string
			Access           []struct {
				Identifier string   `json:"identifier"`
				Actions    []string `json:"actions"`
			}
			Grants []struct {
				Identifier string   `json:"identifier"`
				Privileges []string `json:"privileges"`
			}
		}
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tt := range v.Compile {
		if tt.Engine != "clickhouse" {
			continue
		}
		n++
		t.Run(tt.Name, func(t *testing.T) {
			raw, _ := json.Marshal(tt.Access)
			got := Effective([][]rar.Row{configRows(t, string(raw))}, tt.DB)
			var want Access
			for _, g := range tt.Grants {
				if g.Identifier == tt.DB+"/*" {
					want.Level = Read
					if slices.Contains(g.Privileges, "INSERT") {
						want.Level = Write
					}
					continue
				}
				_, table, _ := strings.Cut(g.Identifier, "/")
				for _, p := range g.Privileges {
					for _, verb := range []string{"select", "insert", "update", "delete"} {
						if (TableGrant{Verb: verb}).Privilege() == p {
							want.Tables = append(want.Tables, TableGrant{tt.DB, table, verb})
						}
					}
				}
			}
			if describe(got) != describe(want) {
				t.Fatalf("Effective = %q, want %q", describe(got), describe(want))
			}
		})
	}
	if n == 0 {
		t.Fatal(fmt.Errorf("no clickhouse compile vectors"))
	}
}

func TestCovers(t *testing.T) {
	grants := []RoleGrant{
		{Role: "w", Access: "SELECT", Database: "core"}, {Role: "w", Access: "INSERT", Database: "core"},
		{Role: "w", Access: "ALTER", Database: "core"},
		{Role: "s", Access: "SELECT", Database: "system", Table: "parts"},
		{Role: "s", Access: "SELECT", Database: "core", Table: "items", Column: true},
		{Role: "a", Access: "ALL"}, {Role: "a", Access: "INSERT", Database: "core", Table: "secret", PartialRevoke: true},
		{Role: "u", Access: "ALTER UPDATE", Database: "core", Table: "items"},
		{Role: "p", Access: "SELECT", Database: "rev"}, {Role: "p", Access: "INSERT", Database: "rev"},
		{Role: "p", Access: "SELECT", Database: "rev", Table: "sec", PartialRevoke: true},
		{Role: "g", Access: "SELECT"}, {Role: "g", Access: "SELECT", Database: "review_", PartialRevoke: true},
	}
	tests := []struct {
		role, db, table, verb string
		want                  bool
	}{
		{"w", "core", "items", "select", true}, {"w", "core", "items", "insert", true},
		{"w", "core", "items", "update", true}, {"w", "core", "items", "delete", true},
		{"w", "otel", "spans", "select", false},
		{"s", "system", "parts", "select", true}, {"s", "system", "query_log", "select", false},
		{"s", "core", "items", "select", false}, // column-level only
		{"a", "otel", "spans", "delete", true}, {"a", "core", "secret", "insert", false}, {"a", "core", "secret", "select", true},
		{"u", "core", "items", "update", true}, {"u", "core", "items", "delete", false},
		{"a", "otel", "spans", "insert", false}, // a revoke anywhere
		{"p", "rev", "secret", "select", false}, {"p", "rev", "open", "select", false}, {"p", "rev", "open", "insert", true},
		{"g", "review_prefix", "t", "select", false}, {"g", "core", "items", "select", false}, // db-prefix revoke
		{"nobody", "core", "items", "select", false},
	}
	for _, tt := range tests {
		g := TableGrant{Database: tt.db, Table: tt.table, Verb: tt.verb}
		if got := Covers(grants, tt.role, g); got != tt.want {
			t.Errorf("Covers(%s, %+v) = %v, want %v", tt.role, g, got, tt.want)
		}
	}
}
