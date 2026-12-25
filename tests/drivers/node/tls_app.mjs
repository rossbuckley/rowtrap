// The workload of tests/ci_gate_tls_test.py for node-postgres. See tests/drivers/tls_app.py.
import pg from "pg";

const client = new pg.Client({ connectionString: process.env.DATABASE_URL });
await client.connect();
const server = (await client.query("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")).rows[0].ssl;
const parents = await client.query("SELECT id FROM parents ORDER BY id LIMIT 8");
for (const { id } of parents.rows) {
  const { rows } = await client.query("SELECT id, note FROM children WHERE parent_id = $1 ORDER BY id", [id]);
  if (rows.length !== 2) throw new Error(`${rows.length} children`);
}
await client.query("CREATE INDEX children_note ON children (note)");
await client.query("ALTER TABLE children ALTER COLUMN note SET NOT NULL");
console.log("RESULT " + JSON.stringify({ client_tls: client.connection.stream.encrypted === true, server_tls: server }));
await client.end();
