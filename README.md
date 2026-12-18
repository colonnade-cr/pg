# querious-pg

Pure-Crystal PostgreSQL Wire Protocol v3.0 server, `pg_catalog` compatibility layer, and wire client for Querious—the Crystal equivalent of Rust's `pgwire` / `datafusion-postgres`. Lets standard PostgreSQL clients (`psql`, JDBC, `libpq`, `crystal-pg`, BI tools) query any `Querious::Session` directly.

## Features

- **PostgreSQL Wire Protocol v3.0 server (`PG::Server`):** Multi-fiber TCP server supporting SSL/TLS negotiation, cleartext/custom authentication (`AuthProvider`), Simple Query, Extended Query (`Parse`, `Bind`, `Describe`, `Execute`, `Sync`), portal pagination, and query cancellation.
- **Built-in `pg_catalog` & `information_schema` (`PG::PgCatalog`):** Exposes virtual `pg_tables`, `pg_namespace`, `pg_class`, `pg_attribute`, `pg_type`, `pg_am`, `pg_roles`, `pg_collation`, `pg_database`, and `information_schema.*` tables for `psql` (`\dt`, `\d`) and driver compatibility.
- **Multi-tenant & governance hooks:** Integrates with `Querious::Security::AuthProvider`, `QuotaEnforcer`, `UsageMeter`, per-connection statement timeouts, and custom `SessionProvider` / `QueryExecutor` callbacks.
- **Built-in wire client (`PG::WireClient`):** Pure-Crystal PostgreSQL v3 wire client for testing and programmatic queries over TCP/TLS.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  querious-pg:
    github: querious-cr/pg
    branch: main
```

**Native prerequisites:** `libssl-dev` (for SSL/TLS negotiation and `querious-metrics` security primitives).

## Quick Example

```crystal
require "querious-pg"

session = Querious::Session.new
server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 5433)
server.start

client = Querious::PG::WireClient.new(TCPSocket.new("127.0.0.1", server.port), ssl_negotiate: false)
cols, rows = client.simple_query("SELECT 1 + 1 AS two")
puts "#{cols} => #{rows}"

client.close
server.stop
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```
