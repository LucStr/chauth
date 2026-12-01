package chproxy

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LucStr/chauth/internal/chapi"
	"github.com/LucStr/chauth/internal/chconfig"
	"github.com/LucStr/chauth/internal/chtest"
	"github.com/LucStr/chauth/internal/chwire"
)

// TestAuthorizationDetails: consent rows narrow whole databases, run rows narrow to declared tables
// and verbs, and ClickHouse itself refuses everything else with ACCESS_DENIED.
func TestAuthorizationDetails(t *testing.T) {
	setup := []string{"CREATE ROLE IF NOT EXISTS chauth_core_insert", "GRANT INSERT ON core.* TO chauth_core_insert",
		"GRANT chauth_core_insert TO chauth_admin WITH ADMIN OPTION"}
	// rev: the write role has a table-prefix revoke; pol: a table has a row policy; glob_x: the write
	// role holds SELECT on *.* with a database-prefix revoke; blind: the admin may not see its policies.
	for _, db := range []string{"rev", "pol", "glob_x", "blind"} {
		setup = append(setup, "CREATE DATABASE "+db, "CREATE TABLE "+db+".secret (id UInt8) ENGINE = Memory", "INSERT INTO "+db+".secret VALUES (1), (2)",
			"CREATE ROLE chauth_"+db+"_read", "GRANT SELECT ON "+db+".* TO chauth_"+db+"_read",
			"CREATE ROLE chauth_"+db+"_write", "GRANT SELECT, INSERT ON "+db+".* TO chauth_"+db+"_write",
			"GRANT chauth_"+db+"_read, chauth_"+db+"_write TO chauth_admin WITH ADMIN OPTION",
			"GRANT SELECT, INSERT, ALTER UPDATE, ALTER DELETE ON "+db+".* TO chauth_admin WITH GRANT OPTION")
	}
	// ro: read-only, its read role names one table, and the admin can grant only that one.
	setup = append(setup, "GRANT SHOW ROW POLICIES ON rev.* TO chauth_admin", "GRANT SHOW ROW POLICIES ON pol.* TO chauth_admin",
		"GRANT SHOW ROW POLICIES ON glob_x.* TO chauth_admin", "GRANT SHOW ROW POLICIES ON ro.* TO chauth_admin",
		"CREATE DATABASE ro", "CREATE TABLE ro.secret (id UInt8) ENGINE = Memory", "CREATE TABLE ro.other (id UInt8) ENGINE = Memory",
		"CREATE ROLE chauth_ro_read", "GRANT SELECT ON ro.secret TO chauth_ro_read", "GRANT chauth_ro_read TO chauth_admin WITH ADMIN OPTION",
		"GRANT SELECT ON ro.secret TO chauth_admin WITH GRANT OPTION")
	setup = append(setup, "REVOKE SELECT ON rev.sec* FROM chauth_rev_write",
		"GRANT SELECT ON *.* TO chauth_glob_x_write", "REVOKE SELECT ON glob_*.* FROM chauth_glob_x_write",
		"CREATE ROW POLICY chauth_test_pol ON pol.secret AS restrictive FOR SELECT USING id = 1 TO chauth_pol_write")
	for _, stmt := range setup {
		mustRoot(t, stmt)
	}
	t.Cleanup(func() {
		for _, stmt := range []string{"DROP ROW POLICY IF EXISTS chauth_test_pol ON pol.secret", "DROP DATABASE IF EXISTS rev", "DROP DATABASE IF EXISTS pol", "DROP DATABASE IF EXISTS glob_x",
			"DROP DATABASE IF EXISTS blind", "DROP DATABASE IF EXISTS ro", "DROP ROLE IF EXISTS chauth_rev_read, chauth_rev_write, chauth_pol_read, chauth_pol_write, " +
				"chauth_glob_x_read, chauth_glob_x_write, chauth_blind_read, chauth_blind_write, chauth_ro_read"} {
			mustRoot(t, stmt)
		}
	})
	insertRole := chRole("ins", "{instance: main, role: chauth_core_insert, level: write}") + binding("ins", "ins", user(chtest.User))
	h := start(t, chRole("everything", `{instance: main, database: "*", level: write}`)+binding("everything", "everything", user(chtest.User))+queryLog+insertRole,
		func(c *chconfig.Config) {
			c.OIDC.RequireDetailsClients = []string{chtest.Client}
			c.Instances[0].Roles = append(c.Instances[0].Roles, "chauth_core_insert")
			c.Instances[0].Databases = append(c.Instances[0].Databases, "rev", "pol", "glob_x", "blind", "ro")
			c.Instances[0].ReadOnlyDatabases = append(c.Instances[0].ReadOnlyDatabases, "ro")
		})
	row := func(id string, kv ...any) map[string]any {
		m := map[string]any{"type": "clickhouse", "locations": []string{chtest.Audience}, "identifier": id}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	tok := func(details ...map[string]any) string {
		c := chtest.Claims{}
		if details != nil {
			c.Details = details
		}
		return shared.Issuer.Token(c)
	}
	run := tok(row("core", "tables", []any{
		map[string]any{"name": "items", "verbs": []string{"insert", "select", "delete"}},
	}))
	consent := tok(row("*", "actions", []string{"read"}), row("core", "actions", []string{"write"}))
	starWrite := tok(row("*", "actions", []string{"write"}), row("core", "actions", []string{"read"}))
	sysRun := tok(row("system", "tables", []any{
		map[string]any{"name": "parts", "verbs": []string{"select", "insert"}},
		map[string]any{"name": "query_log", "verbs": []string{"select"}},
	}))
	secretRun := func(db string) string {
		return tok(row(db, "tables", []any{map[string]any{"name": "secret", "verbs": []string{"select", "insert"}}}))
	}
	none := shared.Issuer.Token(chtest.Claims{Scope: "clickhouse:write", Client: chtest.CLIClient})
	agentWithout := tok()
	roRun := tok(row("ro", "tables", []any{
		map[string]any{"name": "secret", "verbs": []string{"select", "insert"}},
		map[string]any{"name": "other", "verbs": []string{"select"}},
	}))
	null := shared.Issuer.Token(chtest.Claims{Details: json.RawMessage("null")})
	denied := int32(chwire.CodeAccessDenied)
	tests := []struct {
		name, tok, db, stmt string
		code                int32 // 0 ok, else the ClickHouse error code
	}{
		{"run: insert declared table", run, "core", "INSERT INTO core.items VALUES (42)", 0},
		{"run: select declared table", run, "core", "SELECT count() FROM core.items", 0},
		{"run: delete declared table", run, "core", "ALTER TABLE core.items DELETE WHERE id = 4242", 0},
		{"run: insert undeclared table", run, "core", "INSERT INTO core.big VALUES (42)", denied},
		{"run: select undeclared table", run, "core", "SELECT count() FROM core.big", denied},
		{"run: no DDL on declared table", run, "core", "ALTER TABLE core.items ADD COLUMN x UInt8", denied},
		{"run: no DDL in the database", run, "core", "CREATE TABLE core.probe (a UInt8) ENGINE = Memory", denied},
		{"run: other database", run, "core", "SELECT count() FROM otel.spans", denied},
		{"run: named role dropped", run, "core", "SELECT count() FROM system.query_log", denied},
		{"run: undeclared database refused", run, "otel", "SELECT 1", denied},
		{"consent: write override", consent, "core", "INSERT INTO core.big VALUES (42)", 0},
		{"consent: star is read", consent, "otel", "SELECT count() FROM otel.spans", 0},
		{"consent: star refuses insert", consent, "otel", "INSERT INTO otel.spans VALUES (42)", denied},
		{"consent: named role follows star", consent, "core", "SELECT count() FROM system.query_log", 0},
		{"consent: db read beats a named write role", starWrite, "core", "INSERT INTO core.big VALUES (42)", denied},
		{"consent: star write", starWrite, "otel", "INSERT INTO otel.spans VALUES (42)", 0},
		{"run: no SHOW ROW POLICIES on system", sysRun, "system", "SELECT count() FROM system.parts", denied},
		{"run: no SHOW ROW POLICIES on the database", secretRun("blind"), "blind", "SELECT count() FROM blind.secret", denied},
		{"no claim: database without SHOW ROW POLICIES", none, "blind", "SELECT count() FROM blind.secret", 0},
		{"run: select on a read-only database", roRun, "ro", "SELECT count() FROM ro.secret", 0},
		{"run: no insert on a read-only database", roRun, "ro", "INSERT INTO ro.secret VALUES (1)", denied},
		{"run: read-only table the role does not name", roRun, "ro", "SELECT count() FROM ro.other", denied},
		{"run: no write on a read-only database", sysRun, "system", "INSERT INTO system.parts SELECT * FROM system.parts LIMIT 0", denied},
		{"run: only what the binding's role holds", sysRun, "system", "SELECT count() FROM system.query_log", denied},
		{"run: prefix revoke on the role refuses the database", secretRun("rev"), "rev", "SELECT count() FROM rev.secret", denied},
		{"run: database-prefix revoke on the role refuses", secretRun("glob_x"), "glob_x", "SELECT count() FROM glob_x.secret", denied},
		{"run: row policy refuses the database", secretRun("pol"), "pol", "SELECT count() FROM pol.secret", denied},
		{"no claim: row policy applies", none, "pol", "SELECT count() FROM pol.secret HAVING count() = 1", 0},
		{"required client without the claim", agentWithout, "otel", "SELECT 1", denied},
		{"no claim: reads", none, "otel", "SELECT count() FROM otel.spans", 0},
		{"no claim caps at read, write scope or not", none, "otel", "INSERT INTO otel.spans VALUES (42)", denied},
		{"null claim refused", null, "otel", "SELECT 1", denied},
	}
	ctx := context.Background()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Run("native", func(t *testing.T) {
				c, err := h.nativeOpen(ctx, tt.db, tt.tok, nil)
				if err == nil {
					defer c.Close()
					err = c.Exec(ctx, tt.stmt)
				}
				if code := nativeCode(err); err != nil && code != tt.code || err == nil && tt.code != 0 {
					t.Errorf("%v (code %d), want code %d", err, code, tt.code)
				}
			})
			t.Run("http", func(t *testing.T) {
				status, body, hdr := h.do(t, "database="+tt.db, nil, tt.tok, tt.stmt)
				code, _ := strconv.Atoi(hdr.Get("X-ClickHouse-Exception-Code"))
				if status == 200 != (tt.code == 0) || tt.code != 0 && int32(code) != tt.code {
					t.Errorf("%d %s, want code %d", status, body, tt.code)
				}
			})
		})
	}

	t.Run("run token ends the connection at its expiry", func(t *testing.T) {
		short := shared.Issuer.Token(chtest.Claims{TTL: 2 * time.Second,
			Details: []any{row("core", "tables", []any{map[string]any{"name": "items", "verbs": []string{"select"}}})}})
		c, err := h.nativeOpen(ctx, "core", short, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		start := time.Now()
		err = c.Exec(ctx, "SELECT sleep(3) UNION ALL SELECT sleep(3) UNION ALL SELECT sleep(3) SETTINGS max_threads = 1")
		if err == nil || time.Since(start) > 6*time.Second {
			t.Errorf("a 9s query ran %s on a 2s run token: %v", time.Since(start).Round(time.Second), err)
		}
	})
	for _, tt := range []struct {
		tok, db string
		status  int
		tables  []string // nil: skip the check
	}{
		{consent, "core", 200, []string{"big", "items"}}, {consent, "otel", 200, []string{"spans"}}, {none, "main/core", 200, []string{"big", "items"}},
		{run, "core", 200, []string{"items"}}, {run, "otel", 403, nil},
		{consent, "nope", 404, nil}, {consent, "", 404, nil}, {consent, "main/nope", 404, nil}, {"", "core", 401, nil},
	} {
		var rows []chapi.Table
		status := getJSON(t, h.url+chapi.TablesPath+"?db="+tt.db, tt.tok, &rows)
		var names []string
		for _, r := range rows {
			names = append(names, r.Table)
			if r.Table == "big" && r.EstimatedRows < 4000000 {
				t.Errorf("tables %s: %+v", tt.db, r)
			}
		}
		if status != tt.status || tt.tables != nil && strings.Join(names, ",") != strings.Join(tt.tables, ",") {
			t.Errorf("tables %q: %d %v, want %d %v", tt.db, status, names, tt.status, tt.tables)
		}
	}
}
