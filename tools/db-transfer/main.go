// db-transfer copies schema version 2 from SQLite into an unused PostgreSQL database.
package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

const schemaVersion = "2"

// This utility is pinned to v2. Keep this DDL in sync with core's schema v2.
var targetSchema = []string{
	"CREATE TABLE IF NOT EXISTS bridge_config (id TEXT PRIMARY KEY, value TEXT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS bridge_accounts (id TEXT PRIMARY KEY, login TEXT NOT NULL UNIQUE, password TEXT NOT NULL, admin BOOLEAN NOT NULL, blocked BOOLEAN NOT NULL)",
	"CREATE TABLE IF NOT EXISTS bridge_records (owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, kind TEXT NOT NULL, id TEXT NOT NULL, lookup TEXT, value TEXT NOT NULL, ready_at BIGINT, outage_started BIGINT, PRIMARY KEY(owner,kind,id), UNIQUE(kind,lookup))",
	"CREATE TABLE IF NOT EXISTS bridge_tickets (digest TEXT PRIMARY KEY, kind TEXT NOT NULL, owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, expires BIGINT NOT NULL)",
	"CREATE INDEX IF NOT EXISTS bridge_outbox_ready ON bridge_records (kind,ready_at,owner,id) WHERE kind='outbox'",
	"CREATE TABLE IF NOT EXISTS bridge_down_attempts (owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, episode TEXT NOT NULL, delivery TEXT NOT NULL, PRIMARY KEY(owner,episode,delivery))",
	"CREATE TABLE IF NOT EXISTS bridge_auto_cimd (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, client_id TEXT NOT NULL, state TEXT NOT NULL, generation TEXT NOT NULL, touched BIGINT NOT NULL, lease_until BIGINT NOT NULL)",
	"CREATE TABLE IF NOT EXISTS bridge_auto_cimd_holds (owner TEXT NOT NULL REFERENCES bridge_accounts(id) ON DELETE CASCADE, profile TEXT NOT NULL REFERENCES bridge_auto_cimd(id) ON DELETE CASCADE, expires BIGINT NOT NULL, PRIMARY KEY(owner,profile))",
	"CREATE INDEX IF NOT EXISTS bridge_auto_cimd_holds_profile ON bridge_auto_cimd_holds(profile,expires)",
	"CREATE TABLE IF NOT EXISTS bridge_auto_cimd_artifact_holds (owner TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, profile TEXT NOT NULL REFERENCES bridge_auto_cimd(id) ON DELETE CASCADE, expires BIGINT NOT NULL, PRIMARY KEY(owner,kind,id), FOREIGN KEY(owner,kind,id) REFERENCES bridge_records(owner,kind,id) ON DELETE CASCADE)",
	"CREATE INDEX IF NOT EXISTS bridge_auto_cimd_artifact_holds_profile ON bridge_auto_cimd_artifact_holds(profile,expires)",
}

var targetDCRSchema = []string{
	"CREATE TABLE IF NOT EXISTS bridge_incoming_dcr_issuers (issuer TEXT PRIMARY KEY)",
	"CREATE TABLE IF NOT EXISTS bridge_incoming_dcr_clients (client_id TEXT PRIMARY KEY, issuer TEXT NOT NULL REFERENCES bridge_incoming_dcr_issuers(issuer) ON DELETE CASCADE, client_name TEXT NOT NULL, redirects TEXT NOT NULL, refresh BOOLEAN NOT NULL, issued_at BIGINT NOT NULL, used_at BIGINT)",
	"CREATE INDEX IF NOT EXISTS bridge_incoming_dcr_issuer ON bridge_incoming_dcr_clients(issuer)",
	"CREATE INDEX IF NOT EXISTS bridge_incoming_dcr_unused ON bridge_incoming_dcr_clients(issued_at) WHERE used_at IS NULL",
}

var tables = []struct {
	name, columns string
}{
	{"bridge_config", "id,value"},
	{"bridge_accounts", "id,login,password,admin,blocked"},
	{"bridge_records", "owner,kind,id,lookup,value,ready_at,outage_started"},
	{"bridge_tickets", "digest,kind,owner,expires"},
	{"bridge_down_attempts", "owner,episode,delivery"},
	{"bridge_auto_cimd", "id,issuer,client_id,state,generation,touched,lease_until"},
	{"bridge_auto_cimd_holds", "owner,profile,expires"},
	{"bridge_auto_cimd_artifact_holds", "owner,kind,id,profile,expires"},
	{"bridge_incoming_dcr_issuers", "issuer"},
	{"bridge_incoming_dcr_clients", "client_id,issuer,client_name,redirects,refresh,issued_at,used_at"},
}

var errNonempty = errors.New("PostgreSQL already contains MCP Bridge data")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	path := os.Getenv("MIGRATION_SQLITE_PATH")
	dsn := os.Getenv("MIGRATION_POSTGRES_DSN")
	key, err := base64.StdEncoding.DecodeString(os.Getenv("ENCRYPTION_KEY"))
	if path == "" || dsn == "" || err != nil || len(key) != 32 {
		fmt.Fprintln(os.Stderr, "Set MIGRATION_SQLITE_PATH, MIGRATION_POSTGRES_DSN and the original ENCRYPTION_KEY (32 bytes in standard base64)")
		os.Exit(1)
	}
	counts, err := transfer(ctx, path, dsn)
	if err != nil {
		// Driver errors may include connection parameters or values from database rows.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for i, table := range tables {
		fmt.Printf("%s: %d rows\n", table.name, counts[i])
	}
}

func transfer(ctx context.Context, path, dsn string) ([]int64, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("could not resolve SQLite file path")
	}
	sourceURL := url.URL{Scheme: "file", Path: filepath.ToSlash(path), RawQuery: "mode=ro"}
	source, err := sql.Open("sqlite", sourceURL.String())
	if err != nil {
		return nil, errors.New("could not open SQLite source")
	}
	defer source.Close()
	from, err := source.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, errors.New("could not start SQLite snapshot")
	}
	defer from.Rollback()
	var version string
	err = from.QueryRowContext(ctx, "SELECT value FROM bridge_config WHERE id='schema'").Scan(&version)
	if err != nil || version != schemaVersion {
		return nil, fmt.Errorf("SQLite source must be a readable MCP Bridge database with schema version %s", schemaVersion)
	}
	var autoCIMDTables int
	var artifactHolds, artifactSchema bool
	err = from.QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE name IN ('bridge_auto_cimd','bridge_auto_cimd_holds')),
		EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='bridge_auto_cimd_artifact_holds'),
		EXISTS(SELECT 1 FROM bridge_config WHERE id='schema-auto-cimd-artifact-holds' AND value='1')
		FROM sqlite_schema WHERE type='table'`).Scan(&autoCIMDTables, &artifactHolds, &artifactSchema)
	if err != nil || autoCIMDTables == 1 || artifactSchema != artifactHolds || artifactHolds && autoCIMDTables != 2 {
		return nil, errors.New("SQLite source has an incomplete automatic CIMD schema")
	}
	var dcrTables int
	err = from.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type='table'
		AND name IN ('bridge_incoming_dcr_control','bridge_incoming_dcr_issuers','bridge_incoming_dcr_clients')`).Scan(&dcrTables)
	if err != nil || dcrTables != 0 && dcrTables != 3 {
		return nil, errors.New("SQLite source has an incomplete incoming DCR schema")
	}
	if dcrTables == 3 {
		var valid bool
		err := from.QueryRowContext(ctx, "SELECT count(*)=1 AND min(id)=1 FROM bridge_incoming_dcr_control").Scan(&valid)
		if err != nil || !valid {
			return nil, errors.New("SQLite source has an invalid incoming DCR control row")
		}
	}
	target, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("could not open PostgreSQL target")
	}
	defer target.Close()
	to, err := target.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, errors.New("could not start PostgreSQL copy transaction")
	}
	defer to.Rollback()
	// Serialize imports even before the target tables exist. The application must be stopped.
	if _, err := to.ExecContext(ctx, "SELECT pg_advisory_xact_lock(1651665255, 2)"); err != nil {
		return nil, errors.New("could not lock PostgreSQL transfer")
	}
	for _, query := range targetSchema {
		if _, err := to.ExecContext(ctx, query); err != nil {
			return nil, errors.New("could not prepare PostgreSQL target schema")
		}
	}
	var baseTables, dcrRegistry []string
	for _, table := range tables {
		if strings.HasPrefix(table.name, "bridge_incoming_dcr_") {
			dcrRegistry = append(dcrRegistry, table.name)
		} else {
			baseTables = append(baseTables, table.name)
		}
	}
	if _, err := to.ExecContext(ctx, "LOCK TABLE "+strings.Join(baseTables, ", ")+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return nil, errors.New("could not lock PostgreSQL target tables")
	}
	// Match Core's lock order. OAuth takes its account and record locks before
	// DCR control, while cleanup takes DCR control before touching the registry.
	if err := prepareTargetDCR(ctx, to, dcrRegistry); err != nil {
		return nil, err
	}
	for _, table := range tables {
		query := "SELECT EXISTS(SELECT 1 FROM " + table.name
		var args []any
		if table.name == "bridge_config" {
			query += " WHERE NOT ((id='schema' AND value=$1) OR (id='schema-auto-cimd-artifact-holds' AND value='1'))"
			args = append(args, schemaVersion)
		}
		var exists bool
		if err := to.QueryRowContext(ctx, query+")", args...).Scan(&exists); err != nil {
			return nil, fmt.Errorf("could not check target table %s", table.name)
		}
		if exists {
			return nil, errNonempty
		}
	}
	if _, err := to.ExecContext(ctx, `DELETE FROM bridge_config WHERE (id='schema' AND value=$1)
		OR (id='schema-auto-cimd-artifact-holds' AND value='1')`, schemaVersion); err != nil {
		return nil, errors.New("could not prepare default PostgreSQL schema row for copy")
	}
	counts := make([]int64, len(tables))
	for i, table := range tables {
		switch table.name {
		case "bridge_auto_cimd", "bridge_auto_cimd_holds":
			if autoCIMDTables == 0 {
				continue
			}
		case "bridge_auto_cimd_artifact_holds":
			if !artifactHolds {
				continue
			}
		case "bridge_incoming_dcr_issuers", "bridge_incoming_dcr_clients":
			if dcrTables == 0 {
				continue
			}
		}
		n, err := copyTable(ctx, from, to, table.name, table.columns)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", table.name, err)
		}
		counts[i] = n
	}
	if err := to.Commit(); err != nil {
		return nil, errors.New("could not confirm PostgreSQL commit; check target before retrying")
	}
	return counts, nil
}

func prepareTargetDCR(ctx context.Context, tx *sql.Tx, registry []string) error {
	for _, query := range []string{
		"CREATE TABLE IF NOT EXISTS bridge_incoming_dcr_control (id INTEGER PRIMARY KEY CHECK(id=1))",
		"INSERT INTO bridge_incoming_dcr_control(id) VALUES (1) ON CONFLICT(id) DO NOTHING",
		"UPDATE bridge_incoming_dcr_control SET id=id WHERE id=1",
	} {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return errors.New("could not prepare PostgreSQL incoming DCR control")
		}
	}
	for _, query := range targetDCRSchema {
		if _, err := tx.ExecContext(ctx, query); err != nil {
			return errors.New("could not prepare PostgreSQL incoming DCR schema")
		}
	}
	if _, err := tx.ExecContext(ctx, "LOCK TABLE "+strings.Join(registry, ", ")+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return errors.New("could not lock PostgreSQL incoming DCR registry")
	}
	return nil
}

func copyTable(ctx context.Context, from, to *sql.Tx, table, columns string) (int64, error) {
	rows, err := from.QueryContext(ctx, "SELECT "+columns+" FROM "+table)
	if err != nil {
		return 0, errors.New("could not query SQLite rows")
	}
	defer rows.Close()
	width := strings.Count(columns, ",") + 1
	parameters := make([]string, width)
	values := make([]any, width)
	destinations := make([]any, width)
	for i := range width {
		parameters[i] = fmt.Sprintf("$%d", i+1)
		destinations[i] = &values[i]
	}
	var booleanColumns []int
	switch table {
	case "bridge_accounts":
		booleanColumns = []int{3, 4}
	case "bridge_incoming_dcr_clients":
		booleanColumns = []int{4}
	}
	for _, i := range booleanColumns {
		destinations[i] = new(bool)
	}
	statement, err := to.PrepareContext(ctx, "INSERT INTO "+table+"("+columns+") VALUES ("+strings.Join(parameters, ",")+")")
	if err != nil {
		return 0, errors.New("could not prepare PostgreSQL insert")
	}
	defer statement.Close()
	var copied int64
	for rows.Next() {
		if err := rows.Scan(destinations...); err != nil {
			return 0, errors.New("could not read SQLite row")
		}
		for _, i := range booleanColumns {
			values[i] = *destinations[i].(*bool)
		}
		if _, err := statement.ExecContext(ctx, values...); err != nil {
			return 0, errors.New("could not insert PostgreSQL row")
		}
		copied++
	}
	if rows.Err() != nil {
		return 0, errors.New("could not finish reading SQLite rows")
	}
	var sourceCount, targetCount int64
	if err := from.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&sourceCount); err != nil {
		return 0, errors.New("could not count SQLite rows")
	}
	if err := to.QueryRowContext(ctx, "SELECT count(*) FROM "+table).Scan(&targetCount); err != nil {
		return 0, errors.New("could not count PostgreSQL rows")
	}
	if copied != sourceCount || copied != targetCount {
		return 0, errors.New("SQLite and PostgreSQL row counts differ")
	}
	return copied, nil
}
