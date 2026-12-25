// The workload of tests/ci_gate_tls_test.py for pgx and lib/pq. See tests/drivers/tls_app.py.
package main

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	_ "github.com/lib/pq"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	url, driver := os.Getenv("DATABASE_URL"), os.Args[1]
	clientTLS := "null" // lib/pq doesn't say
	var db *sql.DB
	var err error
	if driver == "pgx" {
		config, err := pgx.ParseConfig(url)
		must(err)
		db = stdlib.OpenDB(*config)
	} else {
		db, err = sql.Open("postgres", url)
		must(err)
	}
	db.SetMaxOpenConns(1)
	var serverTLS bool
	must(db.QueryRow("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&serverTLS))
	if driver == "pgx" {
		conn, err := db.Conn(context.Background())
		must(err)
		must(conn.Raw(func(c any) error {
			_, encrypted := c.(*stdlib.Conn).Conn().PgConn().Conn().(*tls.Conn)
			clientTLS = fmt.Sprint(encrypted)
			return nil
		}))
		must(conn.Close())
	}
	var ids []int
	rows, err := db.Query("SELECT id FROM parents ORDER BY id LIMIT 8")
	must(err)
	for rows.Next() {
		var id int
		must(rows.Scan(&id))
		ids = append(ids, id)
	}
	must(rows.Err())
	for _, id := range ids {
		children, err := db.Query("SELECT id, note FROM children WHERE parent_id = $1 ORDER BY id", id)
		must(err)
		n := 0
		for children.Next() {
			n++
		}
		must(children.Err())
		if n != 2 {
			must(fmt.Errorf("%d children", n))
		}
	}
	for _, statement := range []string{"CREATE INDEX children_note ON children (note)", "ALTER TABLE children ALTER COLUMN note SET NOT NULL"} {
		_, err := db.Exec(statement)
		must(err)
	}
	fmt.Printf("RESULT {\"client_tls\": %s, \"server_tls\": %t}\n", clientTLS, serverTLS)
	must(db.Close())
}
