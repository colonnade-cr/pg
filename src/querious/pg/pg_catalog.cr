require "querious-engine"
require "querious-metrics"
require "./pgwire"

module Querious
  module PG
    # Dynamic PostgreSQL catalog compatibility layer providing virtual
    # `information_schema` and `pg_catalog` schemas on any `Querious::Session`.
    #
    # All tables are computed dynamically from `session.default_catalog` on each
    # scan using `Querious::Metrics::VirtualTableExec` (allocating directly from
    # the query's `TaskContext#memory_pool` with zero static off-GC buffers),
    # so tables registered after startup or per-tenant sessions appear immediately.
    module PgCatalog
      SYSTEM_SCHEMAS = {"information_schema", "pg_catalog"}

      PG_CATALOG_OID         =    11_i32
      PUBLIC_SCHEMA_OID      =  2200_i32
      INFORMATION_SCHEMA_OID = 13181_i32
      DEFAULT_OWNER_OID      =    10_i32
      DEFAULT_DATABASE_OID   = 16384_i32

      # Standard PostgreSQL built-in type rows for `pg_catalog.pg_type`:
      # `{oid, typname, typnamespace, typlen, typtype}`
      PG_TYPES = [
        {OID_BOOL, "bool", PG_CATALOG_OID, 1_i16, "b"},
        {OID_BYTEA, "bytea", PG_CATALOG_OID, -1_i16, "b"},
        {19_i32, "name", PG_CATALOG_OID, 64_i16, "b"},
        {OID_INT8, "int8", PG_CATALOG_OID, 8_i16, "b"},
        {OID_INT2, "int2", PG_CATALOG_OID, 2_i16, "b"},
        {OID_INT4, "int4", PG_CATALOG_OID, 4_i16, "b"},
        {OID_TEXT, "text", PG_CATALOG_OID, -1_i16, "b"},
        {26_i32, "oid", PG_CATALOG_OID, 4_i16, "b"},
        {OID_FLOAT4, "float4", PG_CATALOG_OID, 4_i16, "b"},
        {OID_FLOAT8, "float8", PG_CATALOG_OID, 8_i16, "b"},
        {1043_i32, "varchar", PG_CATALOG_OID, -1_i16, "b"},
        {OID_DATE, "date", PG_CATALOG_OID, 4_i16, "b"},
        {OID_TIMESTAMP, "timestamp", PG_CATALOG_OID, 8_i16, "b"},
        {OID_TIMESTAMPTZ, "timestamptz", PG_CATALOG_OID, 8_i16, "b"},
        {OID_NUMERIC, "numeric", PG_CATALOG_OID, -1_i16, "b"},
      ]

      @@register_mutex = Mutex.new

      # Registers virtual `information_schema` and `pg_catalog` schemas (plus
      # common PG catalog helper UDFs) on `session` idempotently.
      def self.register(
        session : Querious::Session,
        database_name : String = session.default_catalog_name,
        owner : String = "querious",
      ) : Nil
        cat = session.default_catalog
        if cat.schema?("information_schema") && cat.schema?("pg_catalog")
          register_helper_udfs(session)
          return
        end

        @@register_mutex.synchronize do
          unless cat.schema?("information_schema")
            cat.register_schema(
              "information_schema",
              InformationSchemaProvider.new(session, database_name, owner)
            )
          end
          unless cat.schema?("pg_catalog")
            cat.register_schema(
              "pg_catalog",
              PgCatalogSchemaProvider.new(session, database_name, owner)
            )
          end
        end

        register_helper_udfs(session)
      end

      def self.system_schema?(name : String) : Bool
        SYSTEM_SCHEMAS.includes?(name.downcase)
      end

      # Deterministic PostgreSQL namespace OID matching built-in OIDs for
      # `pg_catalog` (11), `public` (2200), and `information_schema` (13181).
      def self.namespace_oid(schema_name : String) : Int32
        case schema_name.downcase
        when "pg_catalog"         then PG_CATALOG_OID
        when "public"             then PUBLIC_SCHEMA_OID
        when "information_schema" then INFORMATION_SCHEMA_OID
        else
          20_000_i32 + (fnv1a_32(schema_name) % 70_000_u32).to_i32
        end
      end

      # Deterministic PostgreSQL relation OID for `(schema_name, table_name)` so
      # `pg_class.oid` and `pg_attribute.attrelid` join consistently across scans.
      def self.table_oid(schema_name : String, table_name : String) : Int32
        100_000_i32 + (fnv1a_32("#{schema_name}.#{table_name}") % 1_000_000_000_u32).to_i32
      end

      # Maps a Querious `Columnar::DataType` to its PostgreSQL
      # `information_schema.columns.data_type` SQL type name.
      def self.pg_data_type(data_type : Columnar::DataType) : String
        case data_type.kind
        when .boolean?
          "boolean"
        when .int8?, .int16?, .uint8?
          "smallint"
        when .int32?, .uint16?
          "integer"
        when .int64?, .uint32?, .uint64?, .duration?
          "bigint"
        when .float32?
          "real"
        when .float64?
          "double precision"
        when .utf8_view?
          "text"
        when .binary_view?
          "bytea"
        when .date32?
          "date"
        when .timestamp?
          data_type.timezone ? "timestamp with time zone" : "timestamp without time zone"
        when .decimal128?
          "numeric"
        else
          "text"
        end
      end

      # Maps a Querious `Columnar::DataType` to its PostgreSQL
      # `information_schema.columns.udt_name` internal type name.
      def self.pg_udt_name(data_type : Columnar::DataType) : String
        case data_type.kind
        when .boolean?
          "bool"
        when .int8?, .int16?, .uint8?
          "int2"
        when .int32?, .uint16?
          "int4"
        when .int64?, .uint32?, .uint64?, .duration?
          "int8"
        when .float32?
          "float4"
        when .float64?
          "float8"
        when .utf8_view?
          "text"
        when .binary_view?
          "bytea"
        when .date32?
          "date"
        when .timestamp?
          data_type.timezone ? "timestamptz" : "timestamp"
        when .decimal128?
          "numeric"
        else
          "text"
        end
      end

      # Maps a PostgreSQL type OID to a SQL type name (used by `format_type()`).
      def self.format_type_name(oid : Int32) : String
        case oid
        when OID_BOOL      then "boolean"
        when OID_BYTEA     then "bytea"
        when 19_i32        then "name"
        when OID_INT8      then "bigint"
        when OID_INT2      then "smallint"
        when OID_INT4      then "integer"
        when OID_TEXT      then "text"
        when 26_i32        then "oid"
        when OID_FLOAT4    then "real"
        when OID_FLOAT8    then "double precision"
        when 1043_i32      then "character varying"
        when OID_DATE      then "date"
        when OID_TIMESTAMP then "timestamp without time zone"
        when OID_TIMESTAMPTZ
          "timestamp with time zone"
        when OID_NUMERIC then "numeric"
        else                  "text"
        end
      end

      # Maps a PostgreSQL encoding ID to its canonical encoding name.
      def self.encoding_to_char(code : Int64) : String
        case code
        when 0_i64 then "SQL_ASCII"
        when 6_i64 then "UTF8"
        when 8_i64 then "LATIN1"
        else            "UTF8"
        end
      end

      # Returns `true` if `sql` references `information_schema.` or `pg_catalog.`
      # outside single-quoted string literals and SQL comments.
      def self.catalog_query?(sql : String) : Bool
        stripped = strip_strings_and_comments(sql)
        /(?:\b|")(?:information_schema|pg_catalog)(?:\b|")\s*\./i.matches?(stripped)
      end

      private def self.strip_strings_and_comments(sql : String) : String
        out = String::Builder.new(sql.bytesize)
        i = 0
        len = sql.bytesize
        while i < len
          ch = sql.byte_at(i).chr
          if ch == '\''
            i += 1
            while i < len
              if sql.byte_at(i) == '\''.ord
                if i + 1 < len && sql.byte_at(i + 1) == '\''.ord
                  i += 2
                else
                  i += 1
                  break
                end
              else
                i += 1
              end
            end
            out << ' '
          elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
            i += 2
            while i < len && sql.byte_at(i) != '\n'.ord
              i += 1
            end
            out << ' '
          elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
            i += 2
            while i + 1 < len
              if sql.byte_at(i) == '*'.ord && sql.byte_at(i + 1) == '/'.ord
                i += 2
                break
              end
              i += 1
            end
            out << ' '
          else
            out << ch
            i += 1
          end
        end
        out.to_s
      end

      private def self.fnv1a_32(input : String) : UInt32
        hash = 2_166_136_261_u32
        input.each_byte do |b|
          hash ^= b.to_u32
          hash &*= 16_777_619_u32
        end
        hash
      end

      private def self.register_helper_udfs(session : Querious::Session) : Nil
        unless session.udf?("pg_encoding_to_char")
          session.register_udf("pg_encoding_to_char", Columnar::DataType.utf8_view, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            vals = Array(String).new(len) do |i|
              code = args.empty? ? 6_i64 : extract_int64(args[0], i, 6_i64)
              PgCatalog.encoding_to_char(code)
            end
            Columnar::Utf8ViewArray.from_values(vals, pool: pool)
          end
        end

        unless session.udf?("pg_table_is_visible")
          session.register_udf("pg_table_is_visible", Columnar::DataType.boolean, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            Columnar::BooleanArray.from_values(Array(Bool).new(len, true), pool: pool)
          end
        end

        unless session.udf?("format_type")
          session.register_udf("format_type", Columnar::DataType.utf8_view, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            vals = Array(String).new(len) do |i|
              oid = args.empty? ? OID_TEXT : extract_int64(args[0], i, OID_TEXT.to_i64).to_i32
              PgCatalog.format_type_name(oid)
            end
            Columnar::Utf8ViewArray.from_values(vals, pool: pool)
          end
        end

        unless session.udf?("quote_ident")
          session.register_udf("quote_ident", Columnar::DataType.utf8_view, nullable: true) do |args, pool|
            if args.empty?
              Columnar::Utf8ViewArray.from_nullable([nil.as(String?)], pool: pool)
            else
              col = args[0]
              vals = Array(String?).new(col.length) do |i|
                if col.null?(i)
                  nil
                elsif col.is_a?(Columnar::Utf8ViewArray)
                  s = String.new(col.raw_bytes(i))
                  /\A[a-z_][a-z0-9_]*\z/.matches?(s) ? s : "\"#{s.gsub('"', "\"\"")}\""
                else
                  nil
                end
              end
              Columnar::Utf8ViewArray.from_nullable(vals, pool: pool)
            end
          end
        end
      end

      private def self.extract_int64(col : Columnar::ColumnArray, row : Int32, default : Int64) : Int64
        return default if col.null?(row)
        case col
        when Columnar::Int64Array then col.raw_value(row)
        when Columnar::Int32Array then col.raw_value(row).to_i64
        when Columnar::Int16Array then col.raw_value(row).to_i64
        when Columnar::Int8Array  then col.raw_value(row).to_i64
        else                           default
        end
      end

      # ------------------------------------------------------------------
      # information_schema virtual TableProviders
      # ------------------------------------------------------------------

      # Virtual `information_schema.tables` table.
      class InformationSchemaTablesTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("table_catalog", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("table_schema", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("table_name", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("table_type", Columnar::DataType.utf8_view, nullable: false),
        ])

        @session : Session
        @database_name : String

        def initialize(@session : Session, @database_name : String)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          db_name = @database_name
          Metrics::VirtualTableExec.new("information_schema.tables", SCHEMA, projection, fetch) do |pool|
            rows = [] of {String, String, String, String}
            cat = session.default_catalog
            cat.schema_names.sort.each do |sch_name|
              sch = cat.schema?(sch_name)
              next unless sch
              table_type = PgCatalog.system_schema?(sch_name) ? "VIEW" : "BASE TABLE"
              sch.table_names.sort.each do |tbl_name|
                next unless sch.table?(tbl_name)
                rows << {db_name, sch_name, tbl_name, table_type}
              end
            end

            next nil if rows.empty?

            cols = Array(Columnar::ColumnArray).new(4)
            begin
              cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[0]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[1]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[2]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(rows.map(&.[3]), pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `information_schema.columns` table.
      class InformationSchemaColumnsTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("table_catalog", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("table_schema", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("table_name", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("column_name", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("ordinal_position", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("is_nullable", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("data_type", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("udt_name", Columnar::DataType.utf8_view, nullable: false),
        ])

        @session : Session
        @database_name : String

        def initialize(@session : Session, @database_name : String)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          db_name = @database_name
          Metrics::VirtualTableExec.new("information_schema.columns", SCHEMA, projection, fetch) do |pool|
            catalogs = [] of String
            schemas = [] of String
            tables = [] of String
            col_names = [] of String
            ordinals = [] of Int32
            nullables = [] of String
            data_types = [] of String
            udt_names = [] of String

            cat = session.default_catalog
            cat.schema_names.sort.each do |sch_name|
              sch = cat.schema?(sch_name)
              next unless sch
              sch.table_names.sort.each do |tbl_name|
                tbl = sch.table?(tbl_name)
                next unless tbl
                tbl.schema.fields.each_with_index do |field, idx|
                  catalogs << db_name
                  schemas << sch_name
                  tables << tbl_name
                  col_names << field.name
                  ordinals << (idx + 1).to_i32
                  nullables << (field.nullable? ? "YES" : "NO")
                  data_types << PgCatalog.pg_data_type(field.data_type)
                  udt_names << PgCatalog.pg_udt_name(field.data_type)
                end
              end
            end

            next nil if col_names.empty?

            cols = Array(Columnar::ColumnArray).new(8)
            begin
              cols << Columnar::Utf8ViewArray.from_values(catalogs, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(schemas, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(tables, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(col_names, pool: pool)
              cols << Columnar::Int32Array.from_values(ordinals, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(nullables, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(data_types, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(udt_names, pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `information_schema.schemata` table.
      class InformationSchemaSchemataTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("catalog_name", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("schema_name", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("schema_owner", Columnar::DataType.utf8_view, nullable: false),
        ])

        @session : Session
        @database_name : String
        @owner : String

        def initialize(@session : Session, @database_name : String, @owner : String)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          db_name = @database_name
          owner = @owner
          Metrics::VirtualTableExec.new("information_schema.schemata", SCHEMA, projection, fetch) do |pool|
            sch_names = session.default_catalog.schema_names.sort
            next nil if sch_names.empty?

            cols = Array(Columnar::ColumnArray).new(3)
            begin
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(sch_names.size, db_name), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(sch_names, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(sch_names.size, owner), pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # ------------------------------------------------------------------
      # pg_catalog virtual TableProviders
      # ------------------------------------------------------------------

      # Virtual `pg_catalog.pg_tables` table.
      class PgTablesTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("schemaname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("tablename", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("tableowner", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("tablespace", Columnar::DataType.utf8_view, nullable: true),
          Columnar::Field.new("hasindexes", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("hasrules", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("hastriggers", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("rowsecurity", Columnar::DataType.boolean, nullable: false),
        ])

        @session : Session
        @owner : String

        def initialize(@session : Session, @owner : String)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          owner = @owner
          Metrics::VirtualTableExec.new("pg_catalog.pg_tables", SCHEMA, projection, fetch) do |pool|
            schemanames = [] of String
            tablenames = [] of String

            cat = session.default_catalog
            cat.schema_names.sort.each do |sch_name|
              next if PgCatalog.system_schema?(sch_name)
              sch = cat.schema?(sch_name)
              next unless sch
              sch.table_names.sort.each do |tbl_name|
                next unless sch.table?(tbl_name)
                schemanames << sch_name
                tablenames << tbl_name
              end
            end

            count = tablenames.size
            next nil if count == 0

            cols = Array(Columnar::ColumnArray).new(8)
            begin
              cols << Columnar::Utf8ViewArray.from_values(schemanames, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(tablenames, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(count, owner), pool: pool)
              cols << Columnar::Utf8ViewArray.from_nullable(Array(String?).new(count, nil), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(count, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(count, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(count, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(count, false), pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_namespace` table.
      class PgNamespaceTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("nspname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("nspowner", Columnar::DataType.int32, nullable: false),
        ])

        @session : Session

        def initialize(@session : Session)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          Metrics::VirtualTableExec.new("pg_catalog.pg_namespace", SCHEMA, projection, fetch) do |pool|
            sch_names = session.default_catalog.schema_names.sort
            next nil if sch_names.empty?

            oids = sch_names.map { |name| PgCatalog.namespace_oid(name) }
            owners = Array(Int32).new(sch_names.size, DEFAULT_OWNER_OID)

            cols = Array(Columnar::ColumnArray).new(3)
            begin
              cols << Columnar::Int32Array.from_values(oids, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(sch_names, pool: pool)
              cols << Columnar::Int32Array.from_values(owners, pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_class` table.
      class PgClassTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("relname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("relnamespace", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("relkind", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("relowner", Columnar::DataType.int32, nullable: false),
        ])

        @session : Session

        def initialize(@session : Session)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          Metrics::VirtualTableExec.new("pg_catalog.pg_class", SCHEMA, projection, fetch) do |pool|
            oids = [] of Int32
            relnames = [] of String
            relnamespaces = [] of Int32
            relkinds = [] of String

            cat = session.default_catalog
            cat.schema_names.sort.each do |sch_name|
              sch = cat.schema?(sch_name)
              next unless sch
              ns_oid = PgCatalog.namespace_oid(sch_name)
              kind = PgCatalog.system_schema?(sch_name) ? "v" : "r"
              sch.table_names.sort.each do |tbl_name|
                next unless sch.table?(tbl_name)
                oids << PgCatalog.table_oid(sch_name, tbl_name)
                relnames << tbl_name
                relnamespaces << ns_oid
                relkinds << kind
              end
            end

            next nil if oids.empty?

            owners = Array(Int32).new(oids.size, DEFAULT_OWNER_OID)

            cols = Array(Columnar::ColumnArray).new(5)
            begin
              cols << Columnar::Int32Array.from_values(oids, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(relnames, pool: pool)
              cols << Columnar::Int32Array.from_values(relnamespaces, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(relkinds, pool: pool)
              cols << Columnar::Int32Array.from_values(owners, pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_attribute` table.
      class PgAttributeTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("attrelid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("attname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("atttypid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("attnum", Columnar::DataType.int16, nullable: false),
          Columnar::Field.new("attnotnull", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("attisdropped", Columnar::DataType.boolean, nullable: false),
        ])

        @session : Session

        def initialize(@session : Session)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          session = @session
          Metrics::VirtualTableExec.new("pg_catalog.pg_attribute", SCHEMA, projection, fetch) do |pool|
            attrelids = [] of Int32
            attnames = [] of String
            atttypids = [] of Int32
            attnums = [] of Int16
            attnotnulls = [] of Bool

            cat = session.default_catalog
            cat.schema_names.sort.each do |sch_name|
              sch = cat.schema?(sch_name)
              next unless sch
              sch.table_names.sort.each do |tbl_name|
                tbl = sch.table?(tbl_name)
                next unless tbl
                rel_oid = PgCatalog.table_oid(sch_name, tbl_name)
                tbl.schema.fields.each_with_index do |field, idx|
                  attrelids << rel_oid
                  attnames << field.name
                  atttypids << PG.type_oid(field.data_type)
                  attnums << (idx + 1).to_i16
                  attnotnulls << !field.nullable?
                end
              end
            end

            next nil if attnames.empty?

            attisdroppeds = Array(Bool).new(attnames.size, false)

            cols = Array(Columnar::ColumnArray).new(6)
            begin
              cols << Columnar::Int32Array.from_values(attrelids, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(attnames, pool: pool)
              cols << Columnar::Int32Array.from_values(atttypids, pool: pool)
              cols << Columnar::Int16Array.from_values(attnums, pool: pool)
              cols << Columnar::BooleanArray.from_values(attnotnulls, pool: pool)
              cols << Columnar::BooleanArray.from_values(attisdroppeds, pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_type` table.
      class PgTypeTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("typname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("typnamespace", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("typlen", Columnar::DataType.int16, nullable: false),
          Columnar::Field.new("typtype", Columnar::DataType.utf8_view, nullable: false),
        ])

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          Metrics::VirtualTableExec.new("pg_catalog.pg_type", SCHEMA, projection, fetch) do |pool|
            cols = Array(Columnar::ColumnArray).new(5)
            begin
              cols << Columnar::Int32Array.from_values(PG_TYPES.map(&.[0]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(PG_TYPES.map(&.[1]), pool: pool)
              cols << Columnar::Int32Array.from_values(PG_TYPES.map(&.[2]), pool: pool)
              cols << Columnar::Int16Array.from_values(PG_TYPES.map(&.[3]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(PG_TYPES.map(&.[4]), pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_database` table.
      class PgDatabaseTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("datname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("datdba", Columnar::DataType.int32, nullable: false),
        ])

        @database_name : String

        def initialize(@database_name : String)
        end

        def schema : Columnar::Schema
          SCHEMA
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          db_name = @database_name
          Metrics::VirtualTableExec.new("pg_catalog.pg_database", SCHEMA, projection, fetch) do |pool|
            cols = Array(Columnar::ColumnArray).new(3)
            begin
              cols << Columnar::Int32Array.from_values([DEFAULT_DATABASE_OID], pool: pool)
              cols << Columnar::Utf8ViewArray.from_values([db_name], pool: pool)
              cols << Columnar::Int32Array.from_values([DEFAULT_OWNER_OID], pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # ------------------------------------------------------------------
      # Virtual SchemaProviders
      # ------------------------------------------------------------------

      class InformationSchemaProvider
        include SchemaProvider

        @tables : Hash(String, TableProvider)

        def initialize(session : Session, database_name : String, owner : String)
          @tables = {
            "tables"   => InformationSchemaTablesTable.new(session, database_name).as(TableProvider),
            "columns"  => InformationSchemaColumnsTable.new(session, database_name).as(TableProvider),
            "schemata" => InformationSchemaSchemataTable.new(session, database_name, owner).as(TableProvider),
          }
        end

        def table_names : Array(String)
          @tables.keys
        end

        def table?(name : String) : TableProvider?
          @tables[name.downcase]?
        end
      end

      class PgCatalogSchemaProvider
        include SchemaProvider

        @tables : Hash(String, TableProvider)

        def initialize(session : Session, database_name : String, owner : String)
          @tables = {
            "pg_tables"    => PgTablesTable.new(session, owner).as(TableProvider),
            "pg_namespace" => PgNamespaceTable.new(session).as(TableProvider),
            "pg_class"     => PgClassTable.new(session).as(TableProvider),
            "pg_attribute" => PgAttributeTable.new(session).as(TableProvider),
            "pg_type"      => PgTypeTable.new.as(TableProvider),
            "pg_database"  => PgDatabaseTable.new(database_name).as(TableProvider),
          }
        end

        def table_names : Array(String)
          @tables.keys
        end

        def table?(name : String) : TableProvider?
          @tables[name.downcase]?
        end
      end
    end
  end

  # Convenience CamelCase alias so both `Querious::PG::*` and `Querious::Pg::*` work.
  alias Pg = PG
end
