require "./spec_helper"

private def build_pg_test_session(pool : Arrow::MemoryPool, ctx : Fiber::ExecutionContext = Fiber::ExecutionContext.default)
  session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool, execution_context: ctx))

  items_schema = Arrow::Schema.new([
    Arrow::Field.new("id", Arrow::DataType.int64, nullable: false),
    Arrow::Field.new("price", Arrow::DataType.float64, nullable: true),
    Arrow::Field.new("region", Arrow::DataType.utf8_view, nullable: true),
    Arrow::Field.new("active", Arrow::DataType.boolean, nullable: true),
  ])

  batch = Arrow::RecordBatch.new(items_schema, [
    Arrow::Int64Array.from_values([1_i64, 2_i64, 3_i64, 4_i64, 5_i64], pool: pool),
    Arrow::Float64Array.from_nullable([10.5, 50.0, nil, 30.0, 25.0], pool: pool),
    Arrow::Utf8ViewArray.from_nullable(["east", "west", "east", "east", nil], pool: pool),
    Arrow::BooleanArray.from_nullable([true, false, true, nil, false], pool: pool),
  ] of Arrow::ColumnArray)

  table = session.register_batches("items", items_schema, [batch])
  {session, table}
end

describe "QueryFlow PostgreSQL Wire Protocol v3 Server & Client (QueryFlow::PG)" do
  it "completes SSLRequest plaintext fallback, StartupMessage, AuthenticationOk, ParameterStatus, and ReadyForQuery" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = QueryFlow::PG::WireClient.connect(
          "127.0.0.1",
          server.port,
          user: "alice",
          database: "analytics",
          ssl_negotiate: true
        )
        begin
          client.ssl_rejected?.should be_true
          client.ready_status.should eq('I')
          client.backend_pid.should be > 0
          client.server_params["client_encoding"].should eq("UTF8")
          client.server_params["standard_conforming_strings"].should eq("on")
          client.server_params["DateStyle"].should eq("ISO, MDY")
          client.server_params["server_version"].should contain("QueryFlow")
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "enforces cleartext password authentication (SQLSTATE 28P01 on failure, accepts valid password and validator callback)" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)

      # 1. Static password authentication
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0, password: "s3cr3t-password")
      server.start
      begin
        err = expect_raises(QueryFlow::PG::QueryError) do
          QueryFlow::PG::WireClient.connect("127.0.0.1", server.port, user: "bob", password: "wrong-password")
        end
        err.sqlstate.should eq("28P01")
        err.severity.should eq("FATAL")

        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port, user: "bob", password: "s3cr3t-password")
        begin
          cols, rows = client.simple_query("SELECT COUNT(*) AS cnt FROM items")
          cols.should eq(["cnt"])
          rows.should eq([["5"]])
        ensure
          client.close
        end
      ensure
        server.stop
      end

      # 2. Custom password_validator callback
      validator = ->(user : String, pwd : String) { user == "admin" && pwd == "letmein" }
      server2 = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0, password_validator: validator)
      server2.start
      begin
        err = expect_raises(QueryFlow::PG::QueryError) do
          QueryFlow::PG::WireClient.connect("127.0.0.1", server2.port, user: "guest", password: "letmein")
        end
        err.sqlstate.should eq("28P01")

        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server2.port, user: "admin", password: "letmein")
        begin
          cols, rows = client.simple_query("SELECT current_user")
          cols.should eq(["current_user"])
          rows.should eq([["admin"]])
        ensure
          client.close
        end
      ensure
        server2.stop
        table.release
      end
    end
  end

  it "executes Simple Query ('Q') across Int64, Float64, Utf8View, Boolean, and NULL values with exact Postgres OIDs" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          cols, rows = client.simple_query("SELECT id, price, region, active FROM items ORDER BY id ASC")
          cols.should eq(["id", "price", "region", "active"])

          # Verify exact Postgres type OIDs in RowDescription
          client.last_fields.map(&.type_oid).should eq([
            QueryFlow::PG::OID_INT8,
            QueryFlow::PG::OID_FLOAT8,
            QueryFlow::PG::OID_TEXT,
            QueryFlow::PG::OID_BOOL,
          ])
          client.last_command_tag.should eq("SELECT 5")

          rows.should eq([
            ["1", "10.5", "east", "t"],
            ["2", "50.0", "west", "f"],
            ["3", nil, "east", "t"],
            ["4", "30.0", "east", nil],
            ["5", "25.0", nil, "f"],
          ])

          # Empty query returns EmptyQueryResponse ('I') without error
          empty_cols, empty_rows = client.simple_query("   ;  ")
          empty_cols.should be_empty
          empty_rows.should be_empty
          client.ready_status.should eq('I')
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "executes Extended Query protocol (Parse -> Bind with $1/$2 -> Describe -> Execute -> Sync -> Close) with filtering, aggregation, and pagination" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          # 1. Filtered + aggregated extended query with $1 and $2 parameters
          sql = "SELECT region, SUM(price) AS total, COUNT(*) AS cnt FROM items WHERE region = $1 AND price >= $2 GROUP BY region"
          cols, rows = client.extended_query(sql, ["east", "10.0"] of String?)
          cols.should eq(["region", "total", "cnt"])
          client.last_fields.map(&.type_oid).should eq([
            QueryFlow::PG::OID_TEXT,
            QueryFlow::PG::OID_FLOAT8,
            QueryFlow::PG::OID_INT8,
          ])
          rows.should eq([["east", "40.5", "2"]])
          client.last_command_tag.should eq("SELECT 1")

          # 2. Explicit step-by-step Parse -> Describe('S') -> Bind -> Describe('P') -> Execute (paginated) -> Close -> Sync
          stmt_sql = "SELECT id, region FROM items WHERE price >= $1 AND active = $2 ORDER BY id ASC"
          client.send_parse("s1", stmt_sql, [QueryFlow::PG::OID_FLOAT8, QueryFlow::PG::OID_BOOL])
          client.send_describe('S', "s1")
          client.send_bind("p1", "s1", ["10.0", "t"] of String?)
          client.send_describe('P', "p1")
          client.send_execute("p1", 1) # Fetch 1 row at a time
          client.send_flush

          # Expect: ParseComplete('1'), ParameterDescription('t'), RowDescription('T'),
          # BindComplete('2'), RowDescription('T'), DataRow('D'), PortalSuspended('s') or CommandComplete('C')
          m1 = client.read_message.not_nil!
          m1[0].should eq('1')

          m2 = client.read_message.not_nil!
          m2[0].should eq('t')
          QueryFlow::PG::Wire.parse_parameter_description(m2[1]).should eq([
            QueryFlow::PG::OID_FLOAT8,
            QueryFlow::PG::OID_BOOL,
          ])

          m3 = client.read_message.not_nil!
          m3[0].should eq('T')
          QueryFlow::PG::Wire.parse_row_description(m3[1]).map(&.name).should eq(["id", "region"])

          m4 = client.read_message.not_nil!
          m4[0].should eq('2')

          m5 = client.read_message.not_nil!
          m5[0].should eq('T')

          m6 = client.read_message.not_nil!
          m6[0].should eq('D')
          QueryFlow::PG::Wire.parse_data_row(m6[1]).should eq(["1", "east"])

          m7 = client.read_message.not_nil!
          m7[0].should eq('s') # PortalSuspended because limit=1 stopped before checking EOF

          # Close portal & prepared statement, then Sync
          client.send_close('P', "p1")
          client.send_close('S', "s1")
          client.send_sync
          client.flush

          c1 = client.read_message.not_nil!
          c1[0].should eq('3')
          c2 = client.read_message.not_nil!
          c2[0].should eq('3')
          z = client.read_message.not_nil!
          z[0].should eq('Z')
          z[1][0].chr.should eq('I')

          # 3. Verify SQL string quoting / escaping and untouched literal '$1' inside quotes
          q_cols, q_rows = client.extended_query(
            "SELECT id FROM items WHERE region = $1 OR region = '$1'",
            ["O'Brien"] of String?
          )
          q_cols.should eq(["id"])
          q_rows.should be_empty
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "recovers cleanly from SQL syntax and catalog errors on the same TCP connection" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          # 1. Invalid SQL syntax in Simple Query -> SQLSTATE 42601
          syntax_err = expect_raises(QueryFlow::PG::QueryError) do
            client.simple_query("SELECT FROM WHERE ???")
          end
          syntax_err.sqlstate.should eq("42601")
          client.ready_status.should eq('I')

          # 2. Missing table in Simple Query -> SQLSTATE 42P01
          table_err = expect_raises(QueryFlow::PG::QueryError) do
            client.simple_query("SELECT * FROM does_not_exist")
          end
          table_err.sqlstate.should eq("42P01")
          client.ready_status.should eq('I')

          # 3. Subsequent Simple Query on the exact same TCP connection succeeds
          cols, rows = client.simple_query("SELECT COUNT(*) AS cnt FROM items WHERE region = 'east'")
          cols.should eq(["cnt"])
          rows.should eq([["3"]])

          # 4. Error in Extended Query followed by Sync recovers cleanly
          ext_err = expect_raises(QueryFlow::PG::QueryError) do
            client.extended_query("SELECT * FROM missing_tbl WHERE id = $1", ["1"] of String?)
          end
          ext_err.sqlstate.should eq("42P01")
          client.ready_status.should eq('I')

          # 5. Subsequent Extended Query on the same connection succeeds
          cols2, rows2 = client.extended_query("SELECT id FROM items WHERE id = $1", ["2"] of String?)
          cols2.should eq(["id"])
          rows2.should eq([["2"]])
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "handles psql introspection and session commands (SET, BEGIN/COMMIT/ROLLBACK, version(), current_database(), SHOW)" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = QueryFlow::PG::WireClient.connect(
          "127.0.0.1",
          server.port,
          user: "analyst",
          database: "warehouse"
        )
        begin
          # SET command
          cols, rows = client.simple_query("SET application_name = 'psql'")
          cols.should be_empty
          rows.should be_empty
          client.last_command_tag.should eq("SET")

          # SHOW reflects SET
          cols, rows = client.simple_query("SHOW application_name")
          cols.should eq(["application_name"])
          rows.should eq([["psql"]])

          # SHOW server_version
          cols, rows = client.simple_query("SHOW server_version")
          cols.should eq(["server_version"])
          rows.size.should eq(1)
          rows[0][0].not_nil!.should contain("QueryFlow")

          # SELECT version()
          cols, rows = client.simple_query("SELECT version()")
          cols.should eq(["version"])
          rows.size.should eq(1)
          rows[0][0].not_nil!.should contain("PostgreSQL")
          rows[0][0].not_nil!.should contain("QueryFlow")

          # SELECT current_database()
          cols, rows = client.simple_query("SELECT current_database()")
          cols.should eq(["current_database"])
          rows.should eq([["warehouse"]])

          # Transaction control no-ops
          client.simple_query("BEGIN")
          client.last_command_tag.should eq("BEGIN")

          cols, rows = client.simple_query("SELECT SUM(price) AS total FROM items WHERE region = 'west'")
          cols.should eq(["total"])
          rows.should eq([["50.0"]])

          client.simple_query("COMMIT")
          client.last_command_tag.should eq("COMMIT")

          client.simple_query("ROLLBACK")
          client.last_command_tag.should eq("ROLLBACK")
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "serves multiple concurrent clients across parallel fibers without leaking off-GC memory" do
    with_checked_pool do |pool|
      ctx = Fiber::ExecutionContext::Parallel.new("pgwire-spec", maximum: 2)
      session, table = build_pg_test_session(pool, ctx)
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0, exec_ctx: ctx)
      server.start

      begin
        done = Channel(Tuple(Int32, Array(Array(String?)))).new(4)
        4.times do |worker_idx|
          ctx.spawn do
            c = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port)
            begin
              _, r = c.extended_query(
                "SELECT region, COUNT(*) AS cnt FROM items WHERE region = $1 GROUP BY region",
                [worker_idx.even? ? "east" : "west"] of String?
              )
              done.send({worker_idx, r})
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

        results[0].should eq([["east", "3"]])
        results[1].should eq([["west", "1"]])
        results[2].should eq([["east", "3"]])
        results[3].should eq([["west", "1"]])
      ensure
        server.stop
        table.release
      end
    end
  end

  it "formats temporal, narrower numeric, and constant columns with accurate Postgres OIDs and accepts CancelRequest cleanly" do
    with_checked_pool do |pool|
      session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
      schema = Arrow::Schema.new([
        Arrow::Field.new("i32", Arrow::DataType.int32, nullable: false),
        Arrow::Field.new("f32", Arrow::DataType.float32, nullable: false),
        Arrow::Field.new("dt", Arrow::DataType.date32, nullable: false),
        Arrow::Field.new("ts", Arrow::DataType.timestamp(Arrow::TimeUnit::Second), nullable: false),
      ])

      # 2026-01-15 = 20468 days since 1970-01-01; 2026-01-15 12:30:45 UTC = 1768480245
      day_val = (Time.utc(2026, 1, 15) - Time.unix(0)).total_days.to_i32
      ts_val = Time.utc(2026, 1, 15, 12, 30, 45).to_unix

      batch = Arrow::RecordBatch.new(schema, [
        Arrow::Int32Array.from_values([7_i32], pool: pool),
        Arrow::Float32Array.from_values([2.5_f32], pool: pool),
        Arrow::Int32Array.from_values([day_val], pool: pool, data_type: Arrow::DataType.date32),
        Arrow::Int64Array.from_values([ts_val], pool: pool, data_type: Arrow::DataType.timestamp(Arrow::TimeUnit::Second)),
      ] of Arrow::ColumnArray)

      table = session.register_batches("events", schema, [batch])
      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start

      begin
        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          cols, rows = client.simple_query("SELECT i32, f32, dt, ts, 42 AS answer FROM events")
          cols.should eq(["i32", "f32", "dt", "ts", "answer"])
          client.last_fields.map(&.type_oid).should eq([
            QueryFlow::PG::OID_INT4,
            QueryFlow::PG::OID_FLOAT4,
            QueryFlow::PG::OID_DATE,
            QueryFlow::PG::OID_TIMESTAMP,
            QueryFlow::PG::OID_INT8,
          ])
          rows.should eq([["7", "2.5", "2026-01-15", "2026-01-15 12:30:45", "42"]])

          # Extended Describe('S') on a non-row-returning command yields NoData ('n')
          client.send_parse("set_stmt", "SET client_encoding = 'UTF8'")
          client.send_describe('S', "set_stmt")
          client.send_sync
          client.flush

          client.read_message.not_nil![0].should eq('1') # ParseComplete
          client.read_message.not_nil![0].should eq('t') # ParameterDescription
          client.read_message.not_nil![0].should eq('n') # NoData
          client.read_message.not_nil![0].should eq('Z') # ReadyForQuery

          # Send CancelRequest (80877102) on a separate TCP socket
          cancel_sock = TCPSocket.new("127.0.0.1", server.port)
          begin
            cancel_sock.write_bytes(16_i32, IO::ByteFormat::BigEndian)
            cancel_sock.write_bytes(QueryFlow::PG::CANCEL_REQUEST_CODE, IO::ByteFormat::BigEndian)
            cancel_sock.write_bytes(client.backend_pid, IO::ByteFormat::BigEndian)
            cancel_sock.write_bytes(client.backend_secret_key, IO::ByteFormat::BigEndian)
            cancel_sock.flush
          ensure
            cancel_sock.close
          end

          # Connection stays healthy after CancelRequest when idle
          _, ping_rows = client.simple_query("SELECT 1")
          ping_rows.should eq([["1"]])
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "honors Extended Protocol Bind binary result format codes for scalar, timestamp, date, and null columns" do
    with_checked_pool do |pool|
      session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))

      schema = Arrow::Schema.new([
        Arrow::Field.new("i64", Arrow::DataType.int64, nullable: false),
        Arrow::Field.new("f64", Arrow::DataType.float64, nullable: false),
        Arrow::Field.new("flag", Arrow::DataType.boolean, nullable: false),
        Arrow::Field.new("sev", Arrow::DataType.uint8, nullable: false),
        Arrow::Field.new("dt", Arrow::DataType.date32, nullable: false),
        Arrow::Field.new("ts", Arrow::DataType.timestamp(Arrow::TimeUnit::Nanosecond), nullable: false),
        Arrow::Field.new("txt", Arrow::DataType.utf8_view, nullable: true),
      ])

      ts_ns = Time.utc(2026, 1, 15, 12, 30, 45).to_unix_ns.to_i64
      date_days = (Time.utc(2026, 1, 15).to_unix // 86_400_i64).to_i32

      null_txt_builder = Arrow::Utf8ViewArrayBuilder.new(1, pool: pool)
      null_txt_builder.append_null
      cols = [
        Arrow::Int64Array.from_values([42_i64], pool: pool),
        Arrow::Float64Array.from_values([3.5_f64], pool: pool),
        Arrow::BooleanArray.from_values([true], pool: pool),
        Arrow::UInt8Array.from_values([17_u8], pool: pool),
        Arrow::Int32Array.from_values([date_days], pool: pool, data_type: Arrow::DataType.date32),
        Arrow::Int64Array.from_values([ts_ns], pool: pool, data_type: Arrow::DataType.timestamp(Arrow::TimeUnit::Nanosecond)),
        null_txt_builder.finish,
      ] of Arrow::ColumnArray
      batch = Arrow::RecordBatch.new(schema, cols)
      table = QueryFlow::MemoryTable.new(schema, [batch])
      session.register_table("bin_events", table)

      server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
      server.start
      begin
        client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port)
        begin
          client.send_parse("bin_stmt", "SELECT i64, f64, flag, sev, dt, ts, txt FROM bin_events")
          client.send_bind("bin_portal", "bin_stmt", [] of String?, result_formats: [1_i16])
          client.send_describe('P', "bin_portal")
          client.send_execute("bin_portal", 0)
          client.send_sync
          client.flush

          client.read_message.not_nil![0].should eq('1') # ParseComplete
          client.read_message.not_nil![0].should eq('2') # BindComplete

          desc_type, desc_payload = client.read_message.not_nil!
          desc_type.should eq('T')
          desc_reader = IO::Memory.new(desc_payload, writable: false)
          num_cols = desc_reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          num_cols.should eq(7_i16)
          fmt_codes = [] of Int16
          num_cols.times do
            QueryFlow::PG::Wire.read_cstring(desc_reader)
            desc_reader.skip(16)
            fmt_codes << desc_reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          end
          fmt_codes.should eq([1_i16, 1_i16, 1_i16, 1_i16, 1_i16, 1_i16, 1_i16])

          row_type, row_payload = client.read_message.not_nil!
          row_type.should eq('D')
          r = IO::Memory.new(row_payload, writable: false)
          r.read_bytes(Int16, IO::ByteFormat::BigEndian).should eq(7_i16)

          # i64 (8 bytes BE)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(8)
          r.read_bytes(Int64, IO::ByteFormat::BigEndian).should eq(42_i64)
          # f64 (8 bytes BE IEEE-754)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(8)
          r.read_bytes(UInt64, IO::ByteFormat::BigEndian).unsafe_as(Float64).should eq(3.5_f64)
          # bool (1 byte)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(1)
          r.read_byte.should eq(1_u8)
          # uint8 -> OID_INT2 (2 bytes BE)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(2)
          r.read_bytes(Int16, IO::ByteFormat::BigEndian).should eq(17_i16)
          # date32 (4 bytes BE days since 2000-01-01)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(4)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(date_days - QueryFlow::PG::Wire::PG_EPOCH_UNIX_DAYS)
          # timestamp (8 bytes BE micros since 2000-01-01)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(8)
          r.read_bytes(Int64, IO::ByteFormat::BigEndian).should eq((ts_ns // 1_000_i64) - QueryFlow::PG::Wire::PG_EPOCH_UNIX_MICROS)
          # NULL text (-1)
          r.read_bytes(Int32, IO::ByteFormat::BigEndian).should eq(-1)

          client.read_message.not_nil![0].should eq('C') # CommandComplete
          client.read_message.not_nil![0].should eq('Z') # ReadyForQuery
        ensure
          client.close
        end
      ensure
        server.stop
        table.release
      end
    end
  end

  it "supports delegated PgWire authenticators (SCRAM-SHA-256 and MD5) seamlessly via QueryFlow::PG::Server and WireClient" do
    with_checked_pool do |pool|
      session, table = build_pg_test_session(pool)

      scram_auth = PgWire::ScramSha256Authenticator.new({"alice" => "scram-secret"})
      scram_server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0, authenticator: scram_auth)
      scram_server.start
      begin
        err = expect_raises(QueryFlow::PG::QueryError) do
          QueryFlow::PG::WireClient.connect("127.0.0.1", scram_server.port, user: "alice", password: "wrong")
        end
        err.sqlstate.should eq("28P01")

        client = QueryFlow::PG::WireClient.connect("127.0.0.1", scram_server.port, user: "alice", password: "scram-secret")
        begin
          _, rows = client.simple_query("SELECT COUNT(*) FROM items")
          rows.should eq([["5"]])
        ensure
          client.close
        end
      ensure
        scram_server.stop
      end

      md5_auth = PgWire::Md5Authenticator.new({"bob" => "md5-secret"})
      md5_server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0, authenticator: md5_auth)
      md5_server.start
      begin
        err = expect_raises(QueryFlow::PG::QueryError) do
          QueryFlow::PG::WireClient.connect("127.0.0.1", md5_server.port, user: "bob", password: "wrong")
        end
        err.sqlstate.should eq("28P01")

        client = QueryFlow::PG::WireClient.connect("127.0.0.1", md5_server.port, user: "bob", password: "md5-secret")
        begin
          _, rows = client.simple_query("SELECT COUNT(*) FROM items")
          rows.should eq([["5"]])
        ensure
          client.close
        end
      ensure
        md5_server.stop
        table.release
      end
    end
  end
end
