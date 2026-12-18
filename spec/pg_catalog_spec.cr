require "./spec_helper"

private def register_empty_table(
  session : Querious::Session,
  name : String,
  schema : Querious::Columnar::Schema,
) : Querious::MemoryTable
  session.register_batches(name, schema, [] of Querious::Columnar::RecordBatch)
end

describe "PostgreSQL Catalog Interoperability (information_schema & pg_catalog)" do
  it "dynamically exposes tables in information_schema.tables including tables registered after PgServer starts" do
    with_checked_pool do |pool|
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      spans_schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("trace_id", Querious::Columnar::DataType.utf8_view, nullable: false),
        Querious::Columnar::Field.new("duration_ns", Querious::Columnar::DataType.int64, nullable: false),
      ])
      spans_tbl = register_empty_table(session, "spans", spans_schema)

      server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      logs_tbl : Querious::MemoryTable? = nil
      rollup_tbl : Querious::MemoryTable? = nil
      begin
        client = Querious::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          # Initial query sees `spans` in public
          cols, rows = client.simple_query(
            "SELECT table_catalog, table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name"
          )
          cols.should eq(["table_catalog", "table_schema", "table_name", "table_type"])
          rows.should eq([["querious", "public", "spans", "BASE TABLE"]])

          # Unfiltered query includes user BASE TABLEs and system VIEWs
          _, all_rows = client.simple_query(
            "SELECT table_schema, table_name, table_type FROM information_schema.tables ORDER BY table_schema, table_name"
          )
          all_rows.should contain(["public", "spans", "BASE TABLE"])
          all_rows.should contain(["information_schema", "tables", "VIEW"])
          all_rows.should contain(["information_schema", "columns", "VIEW"])
          all_rows.should contain(["information_schema", "schemata", "VIEW"])
          all_rows.should contain(["pg_catalog", "pg_tables", "VIEW"])
          all_rows.should contain(["pg_catalog", "pg_class", "VIEW"])

          # Dynamically register a new table in `public` AND a new schema `analytics` AFTER server start
          logs_schema = Querious::Columnar::Schema.new([
            Querious::Columnar::Field.new("body", Querious::Columnar::DataType.utf8_view, nullable: true),
          ])
          logs_tbl = register_empty_table(session, "logs", logs_schema)

          session.register_schema("analytics")
          rollup_tbl = register_empty_table(session, "analytics.rollups", logs_schema)

          # Re-query on the exact same open TCP connection immediately sees the new tables!
          _, updated = client.simple_query(
            "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_type = 'BASE TABLE' ORDER BY table_schema, table_name"
          )
          updated.should eq([
            ["analytics", "rollups", "BASE TABLE"],
            ["public", "logs", "BASE TABLE"],
            ["public", "spans", "BASE TABLE"],
          ])

          # Extended Query protocol with $1 parameter against information_schema.tables
          ext_cols, ext_rows = client.extended_query(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_name",
            ["public"] of String?
          )
          ext_cols.should eq(["table_name"])
          ext_rows.should eq([["logs"], ["spans"]])
        ensure
          client.close
        end
      ensure
        server.stop
        spans_tbl.release
        logs_tbl.try(&.release)
        rollup_tbl.try(&.release)
      end
    end
  end

  it "exposes accurate column metadata and PostgreSQL data types in information_schema.columns and schemata" do
    with_checked_pool do |pool|
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      rich_schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("trace_id", Querious::Columnar::DataType.utf8_view, nullable: false),
        Querious::Columnar::Field.new("span_id", Querious::Columnar::DataType.int64, nullable: false),
        Querious::Columnar::Field.new("status_code", Querious::Columnar::DataType.int32, nullable: true),
        Querious::Columnar::Field.new("shard_id", Querious::Columnar::DataType.int16, nullable: false),
        Querious::Columnar::Field.new("duration_ms", Querious::Columnar::DataType.float64, nullable: true),
        Querious::Columnar::Field.new("sample_rate", Querious::Columnar::DataType.float32, nullable: true),
        Querious::Columnar::Field.new("is_error", Querious::Columnar::DataType.boolean, nullable: false),
        Querious::Columnar::Field.new("payload", Querious::Columnar::DataType.binary_view, nullable: true),
        Querious::Columnar::Field.new("event_date", Querious::Columnar::DataType.date32, nullable: false),
        Querious::Columnar::Field.new("start_time", Querious::Columnar::DataType.timestamp(Querious::Columnar::TimeUnit::Nanosecond, timezone: "UTC"), nullable: false),
        Querious::Columnar::Field.new("local_time", Querious::Columnar::DataType.timestamp(Querious::Columnar::TimeUnit::Microsecond), nullable: true),
        Querious::Columnar::Field.new("cost", Querious::Columnar::DataType.decimal128(18, 4), nullable: true),
      ])
      spans_tbl = register_empty_table(session, "spans", rich_schema)
      session.register_schema("custom_ns")

      server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = Querious::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          cols, rows = client.simple_query(
            "SELECT table_catalog, table_schema, table_name, column_name, ordinal_position, is_nullable, data_type, udt_name " \
            "FROM information_schema.columns WHERE table_name = 'spans' ORDER BY ordinal_position"
          )
          cols.should eq([
            "table_catalog", "table_schema", "table_name", "column_name",
            "ordinal_position", "is_nullable", "data_type", "udt_name",
          ])
          rows.should eq([
            ["querious", "public", "spans", "trace_id", "1", "NO", "text", "text"],
            ["querious", "public", "spans", "span_id", "2", "NO", "bigint", "int8"],
            ["querious", "public", "spans", "status_code", "3", "YES", "integer", "int4"],
            ["querious", "public", "spans", "shard_id", "4", "NO", "smallint", "int2"],
            ["querious", "public", "spans", "duration_ms", "5", "YES", "double precision", "float8"],
            ["querious", "public", "spans", "sample_rate", "6", "YES", "real", "float4"],
            ["querious", "public", "spans", "is_error", "7", "NO", "boolean", "bool"],
            ["querious", "public", "spans", "payload", "8", "YES", "bytea", "bytea"],
            ["querious", "public", "spans", "event_date", "9", "NO", "date", "date"],
            ["querious", "public", "spans", "start_time", "10", "NO", "timestamp with time zone", "timestamptz"],
            ["querious", "public", "spans", "local_time", "11", "YES", "timestamp without time zone", "timestamp"],
            ["querious", "public", "spans", "cost", "12", "YES", "numeric", "numeric"],
          ])

          # Extended Query filtering on information_schema.columns
          _, col_ext = client.extended_query(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = $1 AND ordinal_position = $2",
            ["spans", "2"] of String?
          )
          col_ext.should eq([["span_id", "bigint"]])

          # information_schema.schemata returns public, information_schema, pg_catalog, and custom_ns
          s_cols, s_rows = client.simple_query(
            "SELECT catalog_name, schema_name, schema_owner FROM information_schema.schemata ORDER BY schema_name"
          )
          s_cols.should eq(["catalog_name", "schema_name", "schema_owner"])
          s_rows.should eq([
            ["querious", "custom_ns", "querious"],
            ["querious", "information_schema", "querious"],
            ["querious", "pg_catalog", "querious"],
            ["querious", "public", "querious"],
          ])
        ensure
          client.close
        end
      ensure
        server.stop
        spans_tbl.release
      end
    end
  end

  it "serves pg_catalog tables (pg_tables, pg_namespace, pg_class, pg_attribute, pg_type, pg_database) with joinable OIDs and helper UDFs" do
    with_checked_pool do |pool|
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      # Register with custom database name via Querious::Pg::PgCatalog alias; verify idempotency
      Querious::Pg::PgCatalog.register(session, database_name: "sequins")
      Querious::Pg::PgCatalog.register(session, database_name: "ignored_second_call")

      server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      spans_tbl : Querious::MemoryTable? = nil
      begin
        client = Querious::PG::WireClient.connect("127.0.0.1", server.port, database: "sequins")
        begin
          # 1. Empty session returns 0 rows cleanly for pg_tables
          pt_cols, pt_empty = client.simple_query("SELECT * FROM pg_catalog.pg_tables")
          pt_cols.should eq([
            "schemaname", "tablename", "tableowner", "tablespace",
            "hasindexes", "hasrules", "hastriggers", "rowsecurity",
          ])
          pt_empty.should be_empty

          # Register a table dynamically after connection is open
          spans_schema = Querious::Columnar::Schema.new([
            Querious::Columnar::Field.new("trace_id", Querious::Columnar::DataType.utf8_view, nullable: false),
            Querious::Columnar::Field.new("duration", Querious::Columnar::DataType.int64, nullable: true),
            Querious::Columnar::Field.new("ok", Querious::Columnar::DataType.boolean, nullable: false),
            Querious::Columnar::Field.new("ts", Querious::Columnar::DataType.timestamp(Querious::Columnar::TimeUnit::Nanosecond, timezone: "UTC"), nullable: false),
          ])
          spans_tbl = register_empty_table(session, "spans", spans_schema)

          # 2. pg_catalog.pg_tables now shows `spans`
          _, pt_rows = client.simple_query("SELECT * FROM pg_catalog.pg_tables")
          pt_rows.should eq([
            ["public", "spans", "querious", nil, "f", "f", "f", "f"],
          ])

          # 3. pg_catalog.pg_namespace returns standard PostgreSQL OIDs
          ns_cols, ns_rows = client.simple_query("SELECT oid, nspname, nspowner FROM pg_catalog.pg_namespace ORDER BY oid")
          ns_cols.should eq(["oid", "nspname", "nspowner"])
          ns_rows.should eq([
            ["11", "pg_catalog", "10"],
            ["2200", "public", "10"],
            ["13181", "information_schema", "10"],
          ])

          # 4. pg_catalog.pg_class joined with pg_namespace (standard `psql \dt` pattern)
          cls_cols, cls_rows = client.simple_query(
            "SELECT n.nspname, c.relname, c.relkind, pg_table_is_visible(c.oid) AS visible " \
            "FROM pg_catalog.pg_class c " \
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace " \
            "WHERE c.relkind = 'r' ORDER BY c.relname"
          )
          cls_cols.should eq(["nspname", "relname", "relkind", "visible"])
          cls_rows.should eq([["public", "spans", "r", "t"]])

          # 5. pg_catalog.pg_type contains all standard PG type OIDs
          _, type_rows = client.simple_query("SELECT oid, typname, typnamespace, typlen, typtype FROM pg_catalog.pg_type ORDER BY oid")
          type_map = {} of String => {String?, String?, String?, String?}
          type_rows.each { |r| type_map[r[0].not_nil!] = {r[1], r[2], r[3], r[4]} }
          type_map["16"].should eq({"bool", "11", "1", "b"})
          type_map["17"].should eq({"bytea", "11", "-1", "b"})
          type_map["20"].should eq({"int8", "11", "8", "b"})
          type_map["21"].should eq({"int2", "11", "2", "b"})
          type_map["23"].should eq({"int4", "11", "4", "b"})
          type_map["25"].should eq({"text", "11", "-1", "b"})
          type_map["700"].should eq({"float4", "11", "4", "b"})
          type_map["701"].should eq({"float8", "11", "8", "b"})
          type_map["1082"].should eq({"date", "11", "4", "b"})
          type_map["1114"].should eq({"timestamp", "11", "8", "b"})
          type_map["1184"].should eq({"timestamptz", "11", "8", "b"})
          type_map["1700"].should eq({"numeric", "11", "-1", "b"})

          # 6. 3-way JOIN: pg_attribute + pg_class + pg_type + format_type()
          attr_cols, attr_rows = client.simple_query(
            "SELECT a.attnum, a.attname, t.typname, format_type(a.atttypid, -1) AS fmt, a.attnotnull, a.attisdropped " \
            "FROM pg_catalog.pg_attribute a " \
            "JOIN pg_catalog.pg_class c ON c.oid = a.attrelid " \
            "JOIN pg_catalog.pg_type t ON t.oid = a.atttypid " \
            "WHERE c.relname = 'spans' ORDER BY a.attnum"
          )
          attr_cols.should eq(["attnum", "attname", "typname", "fmt", "attnotnull", "attisdropped"])
          attr_rows.should eq([
            ["1", "trace_id", "text", "text", "t", "f"],
            ["2", "duration", "int8", "bigint", "f", "f"],
            ["3", "ok", "bool", "boolean", "t", "f"],
            ["4", "ts", "timestamptz", "timestamp with time zone", "t", "f"],
          ])

          # 7. pg_catalog.pg_database preserves custom database_name from idempotent register
          db_cols, db_rows = client.simple_query("SELECT oid, datname, datdba FROM pg_catalog.pg_database")
          db_cols.should eq(["oid", "datname", "datdba"])
          db_rows.should eq([["16384", "sequins", "10"]])

          # 8. quote_ident UDF works on information_schema.tables (Grafana pattern)
          _, qi_rows = client.simple_query(
            "SELECT quote_ident(table_name) AS tbl FROM information_schema.tables WHERE table_schema = 'public'"
          )
          qi_rows.should eq([["spans"]])
        ensure
          client.close
        end
      ensure
        server.stop
        spans_tbl.try(&.release)
      end
    end
  end

  it "automatically registers PgCatalog on fresh per-tenant sessions from session_provider and routes catalog queries locally even with query_executor" do
    with_checked_pool do |pool|
      default_session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))

      span_schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("note", Querious::Columnar::DataType.utf8_view, nullable: false),
      ])
      acme_batch = Querious::Columnar::RecordBatch.new(span_schema, [
        Querious::Columnar::Utf8ViewArray.from_values(["information_schema.tables"], pool: pool),
      ] of Querious::Columnar::ColumnArray)
      beta_batch = Querious::Columnar::RecordBatch.new(span_schema, [
        Querious::Columnar::Utf8ViewArray.from_values(["beta-row"], pool: pool),
      ] of Querious::Columnar::ColumnArray)

      auth = Querious::Security::AuthProvider.new
      auth.add_api_key("acme-key", "acme", [Querious::Security::Role::Query])
      auth.add_api_key("beta-key", "beta", [Querious::Security::Role::Query])

      # Fresh per-connection session factory (matching sequins-pro's `@database.session(...)`)
      provider = Querious::PG::Server::SessionProvider.new do |tctx|
        fresh = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        case tctx.try(&.tenant_id)
        when "acme"
          fresh.register_batches("acme_spans", span_schema, [acme_batch])
        when "beta"
          fresh.register_batches("beta_metrics", span_schema, [beta_batch])
        end
        fresh
      end

      # Simulated distributed query_executor that builds its own session WITHOUT PgCatalog
      exec_queries = [] of String
      exec_mutex = Mutex.new
      executor = Querious::PG::Server::QueryExecutor.new do |sql, tctx, cancel|
        exec_mutex.synchronize { exec_queries << sql }
        remote = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        case tctx.try(&.tenant_id)
        when "acme"
          remote.register_batches("acme_spans", span_schema, [acme_batch])
        when "beta"
          remote.register_batches("beta_metrics", span_schema, [beta_batch])
        end
        remote.execute_stream(remote.sql(sql), cancel)
      end

      server = Querious::PG::Server.new(
        session: default_session,
        host: "127.0.0.1",
        port: 0,
        auth_provider: auth,
        session_provider: provider,
        query_executor: executor,
      )
      server.start

      begin
        acme = Querious::PG::WireClient.connect("127.0.0.1", server.port, user: "a", password: "acme-key", ssl_negotiate: false)
        beta = Querious::PG::WireClient.connect("127.0.0.1", server.port, user: "b", password: "beta-key", ssl_negotiate: false)
        begin
          # Tenant A sees only `acme_spans` in information_schema & pg_catalog (Simple & Extended)
          _, acme_tables = acme.simple_query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
          acme_tables.should eq([["acme_spans"]])

          _, acme_pg_tables = acme.extended_query("SELECT tablename FROM pg_catalog.pg_tables")
          acme_pg_tables.should eq([["acme_spans"]])

          # Tenant B sees only `beta_metrics`
          _, beta_tables = beta.simple_query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
          beta_tables.should eq([["beta_metrics"]])

          _, beta_pg_tables = beta.simple_query("SELECT tablename FROM pg_catalog.pg_tables")
          beta_pg_tables.should eq([["beta_metrics"]])

          # Regular query referencing 'information_schema.tables' inside a string literal STILL routes to query_executor
          _, data_rows = acme.simple_query("SELECT note FROM acme_spans WHERE note = 'information_schema.tables'")
          data_rows.should eq([["information_schema.tables"]])

          exec_mutex.synchronize do
            exec_queries.should eq(["SELECT note FROM acme_spans WHERE note = 'information_schema.tables'"])
          end
        ensure
          acme.close
          beta.close
        end
      ensure
        server.stop
        acme_batch.release
        beta_batch.release
      end
    end
  end

  it "handles Grafana, psql, and pgx/v5 meta-queries cleanly (current_setting, SHOW, SET, pg_encoding_to_char, DEALLOCATE, DISCARD)" do
    with_checked_pool do |pool|
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = Querious::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          # Grafana PostgreSQL datasource version check
          cols, rows = client.simple_query("SELECT current_setting('server_version_num')::int")
          cols.should eq(["current_setting"])
          rows.should eq([["160000"]])
          client.last_fields[0].type_oid.should eq(Querious::PG::OID_INT4)

          # current_setting with 2nd missing_ok argument and alias
          cols, rows = client.simple_query("SELECT current_setting('TimeZone', true) AS tz")
          cols.should eq(["tz"])
          rows.should eq([["UTC"]])

          # SHOW commands including multi-word and dotted parameters
          _, ver_num = client.simple_query("SHOW server_version_num")
          ver_num.should eq([["160000"]])

          tz_cols, tz_rows = client.simple_query("SHOW TIME ZONE")
          tz_cols.should eq(["TimeZone"])
          tz_rows.should eq([["UTC"]])

          iso_cols, iso_rows = client.simple_query("SHOW TRANSACTION ISOLATION LEVEL")
          iso_cols.should eq(["transaction_isolation"])
          iso_rows.should eq([["read committed"]])

          # SET TIME ZONE / SET NAMES / dotted SET param
          client.simple_query("SET TIME ZONE 'America/New_York'")
          client.last_command_tag.should eq("SET")
          _, tz_updated = client.simple_query("SHOW TIME ZONE")
          tz_updated.should eq([["America/New_York"]])

          client.simple_query("SET TIME ZONE DEFAULT")
          _, tz_reset = client.simple_query("SHOW TIME ZONE")
          tz_reset.should eq([["UTC"]])

          client.simple_query("SET extra_float_digits = 3")
          _, efd = client.simple_query("SHOW extra_float_digits")
          efd.should eq([["3"]])

          client.simple_query("SET querious.custom_opt = 'enabled'")
          _, custom_opt = client.simple_query("SHOW querious.custom_opt")
          custom_opt.should eq([["enabled"]])

          client.simple_query("SET NAMES 'UTF8'")
          client.last_command_tag.should eq("SET")

          # pg_encoding_to_char (FROM-less meta query)
          enc_cols, enc_rows = client.simple_query("SELECT pg_encoding_to_char(6)")
          enc_cols.should eq(["pg_encoding_to_char"])
          enc_rows.should eq([["UTF8"]])

          _, ascii_rows = client.simple_query("SELECT pg_encoding_to_char(0) AS enc")
          ascii_rows.should eq([["SQL_ASCII"]])

          # current_schemas & pg_is_in_recovery
          _, cs_true = client.simple_query("SELECT current_schemas(true)")
          cs_true.should eq([["{pg_catalog,public}"]])

          _, cs_false = client.simple_query("SELECT current_schemas(false)")
          cs_false.should eq([["{public}"]])

          _, rec_rows = client.simple_query("SELECT pg_is_in_recovery()")
          rec_rows.should eq([["f"]])
          client.last_fields[0].type_oid.should eq(Querious::PG::OID_BOOL)

          # DEALLOCATE, DISCARD, RESET, SAVEPOINT/RELEASE
          client.simple_query("DEALLOCATE ALL")
          client.last_command_tag.should eq("DEALLOCATE")

          client.simple_query("DISCARD ALL")
          client.last_command_tag.should eq("DISCARD")

          client.simple_query("RESET ALL")
          client.last_command_tag.should eq("RESET")

          client.simple_query("SAVEPOINT sp1")
          client.last_command_tag.should eq("SAVEPOINT")

          client.simple_query("RELEASE SAVEPOINT sp1")
          client.last_command_tag.should eq("RELEASE")

          # Extended query protocol works on meta-queries too
          _, ext_ver = client.extended_query("SELECT current_setting('server_version_num')::int")
          ext_ver.should eq([["160000"]])
        ensure
          client.close
        end
      ensure
        server.stop
      end
    end
  end

  it "serves concurrent catalog queries across parallel fibers without leaking memory" do
    with_checked_pool do |pool|
      ctx = Fiber::ExecutionContext::Parallel.new("pg-catalog-spec", maximum: 2)
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool, execution_context: ctx))
      schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
        Querious::Columnar::Field.new("name", Querious::Columnar::DataType.utf8_view, nullable: true),
      ])
      tbl = register_empty_table(session, "metrics", schema)

      server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0, exec_ctx: ctx)
      server.start

      begin
        done = Channel(Tuple(Int32, Array(Array(String?)))).new(4)
        4.times do |i|
          ctx.spawn do
            c = Querious::PG::WireClient.connect("127.0.0.1", server.port)
            begin
              _, r = case i % 4
                     when 0
                       c.simple_query("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
                     when 1
                       c.simple_query("SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'metrics' ORDER BY ordinal_position")
                     when 2
                       c.simple_query("SELECT tablename FROM pg_catalog.pg_tables")
                     else
                       c.simple_query("SELECT typname FROM pg_catalog.pg_type WHERE oid = 20")
                     end
              done.send({i, r})
            ensure
              c.close
            end
          end
        end

        results = {} of Int32 => Array(Array(String?))
        4.times do
          idx, r = done.receive
          results[idx] = r
        end

        results[0].should eq([["metrics"]])
        results[1].should eq([["id", "bigint"], ["name", "text"]])
        results[2].should eq([["metrics"]])
        results[3].should eq([["int8"]])
      ensure
        server.stop
        tbl.release
      end
    end
  end

  it "executes verbatim PostgreSQL 16 psql \\dn, \\dt, and \\d <table> catalog queries" do
      with_checked_pool do |pool|
        session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
        tbl_schema = Querious::Columnar::Schema.new([
          Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
          Querious::Columnar::Field.new("name", Querious::Columnar::DataType.utf8_view, nullable: false),
        ])
        tbl = register_empty_table(session, "spans", tbl_schema)
        server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
        server.start

        begin
          client = Querious::PG::WireClient.connect("127.0.0.1", server.port)
          begin
            # 1. psql \dn
            _, dn_rows = client.simple_query(<<-SQL)
              SELECT n.nspname AS "Name",
                pg_catalog.pg_get_userbyid(n.nspowner) AS "Owner"
              FROM pg_catalog.pg_namespace n
              WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
              ORDER BY 1
            SQL
            dn_rows.should eq([["public", "querious"]])

            # 2. psql \dt
            _, dt_rows = client.simple_query(<<-SQL)
              SELECT n.nspname as "Schema",
                c.relname as "Name",
                CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' END as "Type",
                pg_catalog.pg_get_userbyid(c.relowner) as "Owner"
              FROM pg_catalog.pg_class c
                   LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                   LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam
              WHERE c.relkind IN ('r','p','')
                    AND n.nspname <> 'pg_catalog'
                    AND n.nspname !~ '^pg_toast'
                    AND n.nspname <> 'information_schema'
                AND pg_catalog.pg_table_is_visible(c.oid)
              ORDER BY 1,2
            SQL
            dt_rows.should eq([["public", "spans", "table", "querious"]])

            # 3. psql \d spans (OID lookup + table metadata + attributes + policy + statistic_ext + publication + inherits)
            _, oid_rows = client.simple_query(<<-SQL)
              SELECT c.oid, n.nspname, c.relname
              FROM pg_catalog.pg_class c
                   LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE c.relname OPERATOR(pg_catalog.~) '^(spans)$' COLLATE pg_catalog.default
                AND pg_catalog.pg_table_is_visible(c.oid)
              ORDER BY 2, 3
            SQL
            oid_rows.size.should eq(1)
            rel_oid = oid_rows[0][0].not_nil!

            _, meta_rows = client.simple_query(<<-SQL)
              SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers, c.relrowsecurity, c.relforcerowsecurity, false AS relhasoids, c.relispartition, '', c.reltablespace, CASE WHEN c.reloftype = 0 THEN '' ELSE c.reloftype::pg_catalog.regtype::pg_catalog.text END, c.relpersistence, c.relreplident, am.amname
              FROM pg_catalog.pg_class c
               LEFT JOIN pg_catalog.pg_class tc ON (c.reltoastrelid = tc.oid)
              LEFT JOIN pg_catalog.pg_am am ON (c.relam = am.oid)
              WHERE c.oid = '#{rel_oid}'
            SQL
            meta_rows.size.should eq(1)
            meta_rows[0][1].should eq("r")
            meta_rows[0][14].should eq("heap")

            _, attr_rows = client.simple_query(<<-SQL)
              SELECT a.attname,
                pg_catalog.format_type(a.atttypid, a.atttypmod),
                (SELECT pg_catalog.pg_get_expr(d.adbin, d.adrelid, true)
                 FROM pg_catalog.pg_attrdef d
                 WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum AND a.atthasdef),
                a.attnotnull,
                (SELECT c.collname FROM pg_catalog.pg_collation c, pg_catalog.pg_type t
                 WHERE c.oid = a.attcollation AND t.oid = a.atttypid AND a.attcollation <> t.typcollation) AS attcollation,
                a.attidentity,
                a.attgenerated
              FROM pg_catalog.pg_attribute a
              WHERE a.attrelid = '#{rel_oid}' AND a.attnum > 0 AND NOT a.attisdropped
              ORDER BY a.attnum
            SQL
            attr_rows.map { |r| {r[0], r[1]} }.should eq([{"id", "bigint"}, {"name", "text"}])

            _, pol_rows = client.simple_query(<<-SQL)
              SELECT pol.polname, pol.polpermissive,
                CASE WHEN pol.polroles = '{0}' THEN NULL ELSE pg_catalog.array_to_string(array(select rolname from pg_catalog.pg_roles where oid = any (pol.polroles) order by 1),',') END,
                pg_catalog.pg_get_expr(pol.polqual, pol.polrelid)
              FROM pg_catalog.pg_policy pol
              WHERE pol.polrelid = '#{rel_oid}' ORDER BY 1
            SQL
            pol_rows.should be_empty

            _, stx_rows = client.simple_query(<<-SQL)
              SELECT oid, stxrelid::pg_catalog.regclass, stxnamespace::pg_catalog.regnamespace::pg_catalog.text AS nsp, stxname,
                pg_catalog.pg_get_statisticsobjdef_columns(oid) AS columns,
                'd' = any(stxkind) AS ndist_enabled
              FROM pg_catalog.pg_statistic_ext
              WHERE stxrelid = '#{rel_oid}'
            SQL
            stx_rows.should be_empty
          ensure
            client.close
          end
        ensure
          server.stop
          tbl.release
        end
      end
    end
end
