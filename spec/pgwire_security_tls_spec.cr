require "file_utils"
require "./spec_helper"

private def with_pg_temp_tls_cert(&)
  dir = File.tempname("querious-pg-tls")
  Dir.mkdir_p(dir)
  cert_path = File.join(dir, "cert.pem")
  key_path = File.join(dir, "key.pem")
  status = Process.run(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-nodes",
     "-keyout", key_path, "-out", cert_path,
     "-days", "1", "-subj", "/CN=127.0.0.1"],
    output: Process::Redirect::Close,
    error: Process::Redirect::Close,
  )
  raise "openssl failed" unless status.success?

  server_ctx = OpenSSL::SSL::Context::Server.new
  server_ctx.certificate_chain = cert_path
  server_ctx.private_key = key_path

  client_ctx = OpenSSL::SSL::Context::Client.new
  client_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE

  begin
    yield server_ctx, client_ctx
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe "Hardened Querious::PG::Server (TLS, AuthProvider, TenantContext, Quotas & Timeout)" do
  it "upgrades SSLRequest to TLS, enforces require_ssl, authenticates via AuthProvider (API key & JWT), exposes TenantContext, and enforces quotas & metering" do
    with_pg_temp_tls_cert do |server_ctx, client_ctx|
      pool = Querious::Columnar::MemoryPool.new
      session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
      schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("k", Querious::Columnar::DataType.utf8_view, nullable: false),
        Querious::Columnar::Field.new("v", Querious::Columnar::DataType.int64, nullable: false),
      ])
      batch = Querious::Columnar::RecordBatch.new(
        schema,
        [
          Querious::Columnar::Utf8ViewArray.from_values(["a", "b"], pool: pool),
          Querious::Columnar::Int64Array.from_values([10_i64, 20_i64], pool: pool),
        ] of Querious::Columnar::ColumnArray
      )
      tbl = session.register_batches("kv", schema, [batch])

      auth = Querious::Security::AuthProvider.new
      auth.add_api_key("pg-query-key", "acme", [Querious::Security::Role::Query], project_id: "analytics")
      auth.add_api_key("pg-ingest-only", "acme", [Querious::Security::Role::Ingest])
      auth.add_api_key("pg-admin-key", "root", [Querious::Security::Role::Admin])
      auth.configure_jwt("pg-jwt-secret")

      quota = Querious::Security::QuotaEnforcer.new(
        Querious::Security::QuotaConfig.new(max_concurrent_queries: 1)
      )
      meter = Querious::Security::UsageMeter.new

      server = Querious::PG::Server.new(
        session: session,
        host: "127.0.0.1",
        port: 0,
        ssl_context: server_ctx,
        require_ssl: true,
        auth_provider: auth,
        quota_enforcer: quota,
        usage_meter: meter,
        query_timeout: 5.seconds,
      )
      server.start

      begin
        # 1. Plaintext connection rejected when require_ssl: true
        err_ssl = expect_raises(Querious::PG::QueryError) do
          Querious::PG::WireClient.connect(
            "127.0.0.1", server.port,
            user: "alice", password: "pg-query-key",
            ssl_negotiate: false,
          )
        end
        err_ssl.sqlstate.should eq("28000")

        # 2. Bad password over TLS rejected with 28P01
        err_auth = expect_raises(Querious::PG::QueryError) do
          Querious::PG::WireClient.connect(
            "127.0.0.1", server.port,
            user: "alice", password: "wrong",
            ssl_negotiate: true, ssl_context: client_ctx,
          )
        end
        err_auth.sqlstate.should eq("28P01")

        # 3. Ingest-only key rejected with 42501 (requires Query role)
        err_rbac = expect_raises(Querious::PG::QueryError) do
          Querious::PG::WireClient.connect(
            "127.0.0.1", server.port,
            user: "ingester", password: "pg-ingest-only",
            ssl_negotiate: true, ssl_context: client_ctx,
          )
        end
        err_rbac.sqlstate.should eq("42501")

        # 4. Valid Query API key over TLS -> succeeds, exposes TenantContext, runs SQL & records UsageMeter
        client = Querious::PG::WireClient.connect(
          "127.0.0.1", server.port,
          user: "alice", password: "pg-query-key",
          ssl_negotiate: true, ssl_context: client_ctx,
        )
        begin
          client.ssl_active?.should be_true
          client.server_params["querious.tenant_id"].should eq("acme")
          client.server_params["querious.project_id"].should eq("analytics")
          client.server_params["statement_timeout"].should eq("5000")

          cols, rows = client.simple_query("SELECT SUM(v) AS total FROM kv")
          cols.should eq(["total"])
          rows.should eq([["30"]])

          _, tid_rows = client.simple_query("SELECT current_setting('querious.tenant_id')")
          tid_rows.should eq([["acme"]])

          # SET statement_timeout works
          client.simple_query("SET statement_timeout = '2500ms'")
          _, to_rows = client.simple_query("SHOW statement_timeout")
          to_rows.should eq([["2500ms"]])

          # Quota concurrency enforcement -> SQLSTATE 53300
          permit = quota.acquire_query_slot!("acme")
          begin
            q_err = expect_raises(Querious::PG::QueryError) do
              client.simple_query("SELECT k FROM kv")
            end
            q_err.sqlstate.should eq("53300")
          ensure
            permit.release
          end
        ensure
          client.close
        end

        meter.snapshot("acme").query_count.should eq(1_i64)

        # 5. HS256 JWT authentication over TLS
        jwt = Querious::Security::AuthProvider.sign_jwt({
          "sub"       => JSON::Any.new("jwt-analyst"),
          "tenant_id" => JSON::Any.new("beta-org"),
          "roles"     => JSON::Any.new([JSON::Any.new("query")]),
          "exp"       => JSON::Any.new(Time.utc.to_unix + 300),
        }, "pg-jwt-secret")

        jwt_client = Querious::PG::WireClient.connect(
          "127.0.0.1", server.port,
          user: "jwt-analyst", password: jwt,
          ssl_negotiate: true, ssl_context: client_ctx,
        )
        begin
          jwt_client.ssl_active?.should be_true
          jwt_client.server_params["querious.tenant_id"].should eq("beta-org")
        ensure
          jwt_client.close
        end

        # 6. Admin key can specify tenant_id override
        admin_client = Querious::PG::WireClient.connect(
          "127.0.0.1", server.port,
          user: "admin", password: "pg-admin-key",
          ssl_negotiate: true, ssl_context: client_ctx,
          tenant_id: "customer-99",
        )
        begin
          admin_client.server_params["querious.tenant_id"].should eq("customer-99")
        ensure
          admin_client.close
        end
      ensure
        server.stop
        tbl.release
      end
      pool.used_bytes.should eq(0_i64)
    end
  end

  it "routes PG queries through tenant-scoped session_provider, distributed query_executor, and enforces quota_enforcer query budgets" do
    pool = Querious::Columnar::MemoryPool.new
    default_session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
    acme_session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
    beta_session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))

    schema = Querious::Columnar::Schema.new([
      Querious::Columnar::Field.new("tenant", Querious::Columnar::DataType.utf8_view, nullable: false),
      Querious::Columnar::Field.new("val", Querious::Columnar::DataType.int64, nullable: false),
    ])

    acme_batch = Querious::Columnar::RecordBatch.new(
      schema,
      [
        Querious::Columnar::Utf8ViewArray.from_values(["acme", "acme"], pool: pool),
        Querious::Columnar::Int64Array.from_values([10_i64, 20_i64], pool: pool),
      ] of Querious::Columnar::ColumnArray
    )
    beta_batch = Querious::Columnar::RecordBatch.new(
      schema,
      [
        Querious::Columnar::Utf8ViewArray.from_values(["beta"], pool: pool),
        Querious::Columnar::Int64Array.from_values([999_i64], pool: pool),
      ] of Querious::Columnar::ColumnArray
    )
    acme_big_batch = Querious::Columnar::RecordBatch.new(
      schema,
      [
        Querious::Columnar::Utf8ViewArray.from_values(Array(String).new(1_000, "acme"), pool: pool),
        Querious::Columnar::Int64Array.from_values(Array(Int64).new(1_000) { |i| i.to_i64 }, pool: pool),
      ] of Querious::Columnar::ColumnArray
    )

    acme_tbl = acme_session.register_batches("events", schema, [acme_batch])
    acme_big_tbl = acme_session.register_batches("big_events", schema, [acme_big_batch])
    beta_tbl = beta_session.register_batches("events", schema, [beta_batch])

    auth = Querious::Security::AuthProvider.new
    auth.add_api_key("acme-key", "acme", [Querious::Security::Role::Query])
    auth.add_api_key("beta-key", "beta", [Querious::Security::Role::Query])

    quota = Querious::Security::QuotaEnforcer.new(
      Querious::Security::QuotaConfig.new(max_query_scan_bytes: 4_000_i64)
    )
    meter = Querious::Security::UsageMeter.new

    sessions_by_tenant = {"acme" => acme_session, "beta" => beta_session}
    provider = Querious::PG::Server::SessionProvider.new do |tctx|
      tid = tctx.try(&.tenant_id)
      (tid && sessions_by_tenant[tid]?) || default_session
    end

    # 1. Server with session_provider + quota_enforcer
    server = Querious::PG::Server.new(
      session: default_session,
      host: "127.0.0.1",
      port: 0,
      auth_provider: auth,
      quota_enforcer: quota,
      usage_meter: meter,
      session_provider: provider,
    )
    server.start

    begin
      acme_client = Querious::PG::WireClient.connect(
        "127.0.0.1", server.port,
        user: "acme-user", password: "acme-key", ssl_negotiate: false,
      )
      beta_client = Querious::PG::WireClient.connect(
        "127.0.0.1", server.port,
        user: "beta-user", password: "beta-key", ssl_negotiate: false,
      )
      begin
        # Each tenant sees ONLY its own session's `events` table
        _, acme_rows = acme_client.simple_query("SELECT SUM(val) FROM events")
        acme_rows.should eq([["30"]])

        _, beta_rows = beta_client.simple_query("SELECT SUM(val) FROM events")
        beta_rows.should eq([["999"]])

        # Extended Query also uses tenant-scoped session_provider
        _, ext_rows = acme_client.extended_query("SELECT val FROM events WHERE val > $1", ["15"])
        ext_rows.should eq([["20"]])

        # Budget enforcement: scanning 1_000 rows (~16KB > 4KB scan cap) fails with SQLSTATE 53300
        err = expect_raises(Querious::PG::QueryError) do
          acme_client.simple_query("SELECT tenant, val FROM big_events")
        end
        err.sqlstate.should eq("53300")

        meter.snapshot("acme").queried_bytes.should be > 0_i64
      ensure
        acme_client.close
        beta_client.close
      end
    ensure
      server.stop
    end

    # 2. Server with distributed query_executor callback
    exec_calls = [] of {String, String?}
    exec_mutex = Mutex.new
    executor = Querious::PG::Server::QueryExecutor.new do |sql, tctx, cancel|
      tid = tctx.try(&.tenant_id)
      exec_mutex.synchronize { exec_calls << {sql, tid} }
      sess = (tid && sessions_by_tenant[tid]?) || default_session
      sess.execute_stream(sess.sql(sql), cancel)
    end

    dist_server = Querious::PG::Server.new(
      session: default_session,
      host: "127.0.0.1",
      port: 0,
      auth_provider: auth,
      quota_enforcer: quota,
      session_provider: provider,
      query_executor: executor,
    )
    dist_server.start

    begin
      c = Querious::PG::WireClient.connect(
        "127.0.0.1", dist_server.port,
        user: "beta-user", password: "beta-key", ssl_negotiate: false,
      )
      begin
        cols, rows = c.simple_query("SELECT tenant, val FROM events")
        cols.should eq(["tenant", "val"])
        rows.should eq([["beta", "999"]])

        _, ext_rows = c.extended_query("SELECT val FROM events WHERE val = $1", ["999"])
        ext_rows.should eq([["999"]])
      ensure
        c.close
      end

      exec_mutex.synchronize do
        exec_calls.size.should eq(2)
        exec_calls[0][1].should eq("beta")
        exec_calls[1][1].should eq("beta")
      end
    ensure
      dist_server.stop
      acme_tbl.release
      acme_big_tbl.release
      beta_tbl.release
    end

    pool.used_bytes.should eq(0_i64)
  end
end
