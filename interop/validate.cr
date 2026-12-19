require "../src/querious-pg"

# Self-contained external validation suite for querious-pg:
# Spawns a live Querious::PG::Server on an ephemeral localhost port with test
# tables registered and runs real `psql` CLI commands against it:
#   1. Simple query protocol (SELECT, WHERE, GROUP BY, ORDER BY, LIMIT, JOIN,
#      NULLs, booleans, floats, strings, integers)
#   2. Parameterized / extended query protocol (`psql` `\bind` + `-v` variables)
#   3. `pg_catalog` & `information_schema` introspection (`\dt`, tables, version)
#   4. Multi-statement queries & error recovery on the same `psql` connection
#
# Run from shards/querious-pg:
#   crystal run -Dexecution_context interop/validate.cr

def find_psql_bin : String
  if exe = Process.find_executable("psql")
    return exe
  end

  candidates = [
    "/opt/homebrew/opt/libpq/bin/psql",
    "/opt/homebrew/bin/psql",
    "/usr/local/opt/libpq/bin/psql",
    "/usr/local/bin/psql",
    "/usr/bin/psql",
  ]
  candidates.each do |path|
    return path if File.exists?(path) && File::Info.executable?(path)
  end

  raise "psql binary not found in PATH or standard libpq locations (install postgresql-client or libpq)"
end

def psql_major_version(psql : String) : Int32
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  status = Process.run(psql, ["--version"], output: out_io, error: err_io)
  raise "Failed to check psql --version: #{err_io}" unless status.success?
  if m = /(\d+)\.\d+/.match(out_io.to_s)
    m[1].to_i32
  else
    0
  end
end

def run_psql(
  psql : String,
  port : Int32,
  extra_args : Array(String),
  stdin_sql : String? = nil,
) : {Int32, String, String}
  args = [
    "-h", "127.0.0.1",
    "-p", port.to_s,
    "-U", "querious",
    "-d", "querious",
    "-X",
  ] + extra_args

  env = {
    "PGCONNECT_TIMEOUT" => "10",
  }

  out_io = IO::Memory.new
  err_io = IO::Memory.new
  in_io = stdin_sql ? IO::Memory.new(stdin_sql) : Process::Redirect::Close
  status = Process.run(psql, args, env: env, input: in_io, output: out_io, error: err_io)
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def assert_eq(actual, expected, label : String) : Nil
  unless actual == expected
    raise "Assertion failed (#{label}): expected #{expected.inspect}, got #{actual.inspect}"
  end
end

def assert_true(cond : Bool, label : String) : Nil
  raise "Assertion failed: #{label}" unless cond
end

puts "========================================================================"
puts "querious-pg External Interop Validation vs. live psql CLI"
puts "========================================================================"

t0 = Time.instant
psql = find_psql_bin
psql_major = psql_major_version(psql)
puts "  · Using psql: #{psql} (major version #{psql_major})"

pool = Querious::Columnar::MemoryPool.new
session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))

items_schema = Querious::Columnar::Schema.new([
  Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
  Querious::Columnar::Field.new("dept_id", Querious::Columnar::DataType.int64, nullable: false),
  Querious::Columnar::Field.new("name", Querious::Columnar::DataType.utf8_view, nullable: true),
  Querious::Columnar::Field.new("price", Querious::Columnar::DataType.float64, nullable: true),
  Querious::Columnar::Field.new("active", Querious::Columnar::DataType.boolean, nullable: true),
])

items_batch = Querious::Columnar::RecordBatch.new(items_schema, [
  Querious::Columnar::Int64Array.from_values([1_i64, 2_i64, 3_i64, 4_i64, 5_i64], pool: pool),
  Querious::Columnar::Int64Array.from_values([10_i64, 20_i64, 10_i64, 10_i64, 20_i64], pool: pool),
  Querious::Columnar::Utf8ViewArray.from_nullable(["widget", "gadget", "bolt", "nut", nil], pool: pool),
  Querious::Columnar::Float64Array.from_nullable([10.5, 50.0, nil, 30.0, 25.0], pool: pool),
  Querious::Columnar::BooleanArray.from_nullable([true, false, true, nil, false], pool: pool),
] of Querious::Columnar::ColumnArray)

depts_schema = Querious::Columnar::Schema.new([
  Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
  Querious::Columnar::Field.new("dept_name", Querious::Columnar::DataType.utf8_view, nullable: false),
])

depts_batch = Querious::Columnar::RecordBatch.new(depts_schema, [
  Querious::Columnar::Int64Array.from_values([10_i64, 20_i64], pool: pool),
  Querious::Columnar::Utf8ViewArray.from_values(["hardware", "electronics"], pool: pool),
] of Querious::Columnar::ColumnArray)

items_table = session.register_batches("items", items_schema, [items_batch])
depts_table = session.register_batches("departments", depts_schema, [depts_batch])

server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
server.start

begin
  port = server.port
  puts "  · Live Querious::PG::Server listening on 127.0.0.1:#{port}"

  # 1. Simple query protocol: SELECT, NULLs, booleans, floats, strings, ORDER BY, LIMIT
  puts "  [1/4] Simple query protocol (types, NULLs, WHERE, GROUP BY, ORDER BY, LIMIT, JOIN)..."
  code, out_s, err_s = run_psql(
    psql, port,
    [
      "-v", "ON_ERROR_STOP=1",
      "-A", "-t", "-F", "|", "-P", "null=NULL",
      "-c", "SELECT id, name, price, active FROM items ORDER BY id ASC",
    ],
  )
  assert_eq(code, 0, "simple SELECT exit (stderr=#{err_s})")
  lines = out_s.lines.map(&.strip).reject(&.empty?)
  assert_eq(
    lines,
    [
      "1|widget|10.5|t",
      "2|gadget|50.0|f",
      "3|bolt|NULL|t",
      "4|nut|30.0|NULL",
      "5|NULL|25.0|f",
    ],
    "simple SELECT rows (NULLs, booleans, floats, strings)"
  )

  # WHERE + GROUP BY + ORDER BY + LIMIT + JOIN
  join_sql = <<-SQL
    SELECT d.dept_name, COUNT(*) AS cnt, SUM(i.price) AS total_price
    FROM items i
    JOIN departments d ON i.dept_id = d.id
    WHERE i.price IS NOT NULL
    GROUP BY d.dept_name
    ORDER BY total_price DESC
    LIMIT 2
  SQL
  code, out_s, err_s = run_psql(
    psql, port,
    ["-v", "ON_ERROR_STOP=1", "-A", "-t", "-F", "|", "-c", join_sql],
  )
  assert_eq(code, 0, "JOIN+GROUP BY+ORDER BY+LIMIT exit (stderr=#{err_s})")
  join_lines = out_s.lines.map(&.strip).reject(&.empty?)
  assert_eq(
    join_lines,
    [
      "electronics|2|75.0",
      "hardware|2|40.5",
    ],
    "JOIN + WHERE + GROUP BY + ORDER BY + LIMIT rows"
  )
  puts "    · Verified simple SELECT (all types + NULLs) and JOIN/WHERE/GROUP BY/ORDER BY/LIMIT"

  # 2. Parameterized / Extended Query protocol via psql `\bind` (PG 16+) + `-v` variables
  puts "  [2/4] Parameterized & extended query protocol..."
  if psql_major >= 16
    bind_script = <<-PSQL
      SELECT id, name, price FROM items WHERE dept_id = $1 AND active = $2 ORDER BY id ASC \\bind 10 true \\g
      SELECT d.dept_name, COUNT(*) AS cnt FROM items i JOIN departments d ON i.dept_id = d.id WHERE d.dept_name = $1 GROUP BY d.dept_name \\bind 'hardware' \\g
    PSQL
    code, out_s, err_s = run_psql(
      psql, port,
      ["-v", "ON_ERROR_STOP=1", "-A", "-t", "-F", "|", "-P", "null=NULL"],
      stdin_sql: bind_script,
    )
    assert_eq(code, 0, "psql \\bind extended query exit (stderr=#{err_s})")
    bind_lines = out_s.lines.map(&.strip).reject(&.empty?)
    assert_eq(
      bind_lines,
      [
        "1|widget|10.5",
        "3|bolt|NULL",
        "hardware|3",
      ],
      "psql \\bind extended query rows"
    )
    puts "    · Verified real psql \\bind Extended Query protocol (Parse/Bind/Describe/Execute/Sync)"
  else
    # Fallback for older psql (<16): test psql -v variable binding + WireClient extended query
    code, out_s, err_s = run_psql(
      psql, port,
      [
        "-v", "ON_ERROR_STOP=1",
        "-v", "dept=10",
        "-A", "-t", "-F", "|", "-P", "null=NULL",
        "-c", "SELECT id, name FROM items WHERE dept_id = :dept AND active = true ORDER BY id ASC",
      ],
    )
    assert_eq(code, 0, "psql -v variable query exit (stderr=#{err_s})")
    assert_eq(out_s.lines.map(&.strip).reject(&.empty?), ["1|widget", "3|bolt"], "psql -v rows")

    wc = Querious::PG::WireClient.connect("127.0.0.1", port)
    begin
      _, ext_rows = wc.extended_query(
        "SELECT id, name FROM items WHERE dept_id = $1 AND active = $2 ORDER BY id ASC",
        ["10", "true"] of String?
      )
      assert_eq(ext_rows, [["1", "widget"], ["3", "bolt"]], "WireClient extended query rows")
    ensure
      wc.close
    end
    puts "    · Verified psql -v variable substitution + WireClient extended query (psql < 16)"
  end

  # 3. pg_catalog & information_schema introspection (`\dt`, information_schema.tables, version)
  puts "  [3/4] pg_catalog & information_schema introspection..."
  code, out_s, err_s = run_psql(psql, port, ["-v", "ON_ERROR_STOP=1", "-c", "\\dt"])
  assert_eq(code, 0, "psql \\dt exit (stderr=#{err_s})")
  assert_true(out_s.includes?("items"), "psql \\dt output includes 'items': #{out_s}")
  assert_true(out_s.includes?("departments"), "psql \\dt output includes 'departments': #{out_s}")

  code, out_s, err_s = run_psql(
    psql, port,
    [
      "-v", "ON_ERROR_STOP=1",
      "-A", "-t", "-F", "|",
      "-c", "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name",
    ],
  )
  assert_eq(code, 0, "information_schema.tables exit (stderr=#{err_s})")
  tbl_lines = out_s.lines.map(&.strip).reject(&.empty?)
  assert_eq(tbl_lines, ["departments", "items"], "information_schema.tables public tables")

  code, out_s, err_s = run_psql(
    psql, port,
    ["-v", "ON_ERROR_STOP=1", "-A", "-t", "-c", "SELECT version()"],
  )
  assert_eq(code, 0, "SELECT version() exit (stderr=#{err_s})")
  assert_true(out_s.includes?("Querious"), "SELECT version() includes Querious: #{out_s}")
  puts "    · Verified \\dt, information_schema.tables, and SELECT version()"

  # 4. Multi-statement execution & error recovery on the same psql connection
  puts "  [4/4] Multi-statement queries & error recovery on same connection..."
  code, out_s, err_s = run_psql(
    psql, port,
    ["-v", "ON_ERROR_STOP=1", "-A", "-t", "-c", "SELECT COUNT(*) FROM items; SELECT COUNT(*) FROM departments;"],
  )
  assert_eq(code, 0, "multi-statement -c exit (stderr=#{err_s})")
  # psql -c executes multiple semicolon-separated statements in one Simple Query ('Q') message
  # and prints the last result (or all results depending on psql version); verify no error and valid count
  multi_lines = out_s.lines.map(&.strip).reject(&.empty?)
  assert_true(multi_lines.includes?("2"), "multi-statement output includes departments count '2': #{multi_lines}")

  recovery_script = <<-SQL
    SELECT COUNT(*) AS total_items FROM items;
    SELECT FROM WHERE ???;
    SELECT * FROM table_that_does_not_exist;
    SELECT id, name FROM items WHERE id = 1;
  SQL
  code, out_s, err_s = run_psql(
    psql, port,
    ["-A", "-t", "-F", "|"],
    stdin_sql: recovery_script,
  )
  assert_eq(code, 0, "error recovery session exit (stderr=#{err_s})")
  rec_lines = out_s.lines.map(&.strip).reject(&.empty?)
  assert_eq(rec_lines, ["5", "1|widget"], "error recovery stdout rows before & after errors")
  assert_true(err_s.includes?("ERROR:"), "error recovery stderr contains ERROR messages: #{err_s}")
  puts "    · Verified multi-statement simple query and clean error recovery on same connection"

  elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
  puts "=> PASS querious-pg (all 4 psql protocol suites passed, #{elapsed_ms}ms)"
rescue ex
  puts "=> FAIL querious-pg: #{ex.class}: #{ex.message}"
  exit 1
ensure
  server.stop
  items_table.release
  depts_table.release
end
