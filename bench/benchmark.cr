require "json"
require "../src/querious-pg"

module PgBench
  struct BenchResult
    include JSON::Serializable

    getter name : String
    getter iterations : Int32
    getter min_ms : Float64
    getter median_ms : Float64
    getter p95_ms : Float64
    getter ops_per_sec : Float64
    getter items_per_sec : Float64
    getter unit : String

    def initialize(
      @name : String,
      @iterations : Int32,
      @min_ms : Float64,
      @median_ms : Float64,
      @p95_ms : Float64,
      @ops_per_sec : Float64,
      @items_per_sec : Float64,
      @unit : String,
    )
    end
  end

  struct BenchReport
    include JSON::Serializable

    getter shard : String
    getter benchmarks : Array(BenchResult)

    def initialize(@shard : String, @benchmarks : Array(BenchResult))
    end
  end

  def self.measure(
    name : String,
    items_per_iter : Int64,
    unit : String,
    warmup : Int32 = 2,
    iterations : Int32 = 10,
    &block : -> Nil
  ) : BenchResult
    warmup.times { block.call }

    times = Array(Float64).new(iterations)
    iterations.times do
      t0 = Time.instant
      block.call
      times << (Time.instant - t0).total_milliseconds
    end

    times.sort!
    min_ms = times.first
    mid = times.size // 2
    median_ms = times.size.odd? ? times[mid] : (times[mid - 1] + times[mid]) / 2.0
    p95_idx = ((times.size * 0.95).ceil.to_i - 1).clamp(0, times.size - 1)
    p95_ms = times[p95_idx]

    ops_per_sec = median_ms > 0.0 ? 1000.0 / median_ms : 0.0
    items_per_sec = items_per_iter.to_f64 * ops_per_sec

    BenchResult.new(
      name: name,
      iterations: iterations,
      min_ms: min_ms.round(3),
      median_ms: median_ms.round(3),
      p95_ms: p95_ms.round(3),
      ops_per_sec: ops_per_sec.round(1),
      items_per_sec: items_per_sec.round(1),
      unit: unit,
    )
  end

  def self.print_table(report : BenchReport) : Nil
    puts "Benchmark: #{report.shard}"
    puts "-" * 96
    printf("%-34s %5s %9s %9s %9s %14s %s\n", "Name", "Iters", "Min(ms)", "Med(ms)", "P95(ms)", "Throughput", "Unit")
    puts "-" * 96
    report.benchmarks.each do |b|
      printf(
        "%-34s %5d %9.3f %9.3f %9.3f %14.1f %s\n",
        b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.items_per_sec, b.unit
      )
    end
    puts "-" * 96
  end

  def self.run : Nil
    json_mode = ARGV.includes?("--json")
    results = [] of BenchResult

    pool = Querious::Columnar::MemoryPool.new
    session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))

    schema = Querious::Columnar::Schema.new([
      Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
      Querious::Columnar::Field.new("price", Querious::Columnar::DataType.float64, nullable: false),
      Querious::Columnar::Field.new("region", Querious::Columnar::DataType.utf8_view, nullable: false),
      Querious::Columnar::Field.new("active", Querious::Columnar::DataType.boolean, nullable: false),
    ])

    regions = ["us-east", "us-west", "eu-west", "ap-south"]
    row_count = 10_000
    batch = Querious::Columnar::RecordBatch.new(schema, [
      Querious::Columnar::Int64Array.from_values(Array(Int64).new(row_count) { |i| i.to_i64 }, pool: pool),
      Querious::Columnar::Float64Array.from_values(Array(Float64).new(row_count) { |i| (i % 500) * 1.5 + 1.0 }, pool: pool),
      Querious::Columnar::Utf8ViewArray.from_values(Array(String).new(row_count) { |i| regions[i & 3] }, pool: pool),
      Querious::Columnar::BooleanArray.from_values(Array(Bool).new(row_count) { |i| (i & 1) == 0 }, pool: pool),
    ] of Querious::Columnar::ColumnArray)

    tables = [] of Querious::MemoryTable
    tables << session.register_batches("items", schema, [batch])
    5.times do |idx|
      tables << session.register_batches("metrics_#{idx}", schema, [] of Querious::Columnar::RecordBatch)
    end

    server = Querious::PG::Server.new(session, host: "127.0.0.1", port: 0)
    server.start
    client = Querious::PG::WireClient.connect("127.0.0.1", server.port)

    begin
      # 1. Loopback PG Wire v3 query returning 10k rows
      results << measure("pg_wire_query_10k_rows", 10_000_i64, "rows/s", warmup: 2, iterations: 10) do
        _cols, rows = client.simple_query("SELECT id, price, region, active FROM items")
        raise "Unexpected PG row count: #{rows.size}" unless rows.size == 10_000
      end

      # 2. 100 information_schema.tables / pg_catalog.pg_tables introspection queries
      q_info = "SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name"
      q_pg = "SELECT schemaname, tablename FROM pg_catalog.pg_tables ORDER BY tablename"
      results << measure("pg_catalog_introspect_100", 100_i64, "queries/s", warmup: 2, iterations: 8) do
        total_meta_rows = 0
        100.times do |i|
          _cols, rows = client.simple_query(i.even? ? q_info : q_pg)
          total_meta_rows += rows.size
        end
        raise "Unexpected catalog rows: #{total_meta_rows}" unless total_meta_rows == 600
      end
    ensure
      client.close
      server.stop
      tables.each(&.release)
    end

    report = BenchReport.new("querious-pg", results)
    if json_mode
      puts report.to_json
    else
      print_table(report)
    end
  end
end

PgBench.run
