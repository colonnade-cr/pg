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
          register_helper_udfs(session, owner)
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

        register_helper_udfs(session, owner)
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
        # Fast zero-allocation pre-check before stripping quotes/comments & running regex
        return false unless sql.includes?('.')
        return false unless contains_ascii_ci?(sql, "information_schema") || contains_ascii_ci?(sql, "pg_catalog")
        stripped = strip_strings_and_comments(sql)
        /(?:\b|")(?:information_schema|pg_catalog)(?:\b|")\s*\./i.matches?(stripped)
      end

      # Fast zero-allocation ASCII case-insensitive substring check.
      private def self.contains_ascii_ci?(haystack : String, needle_lower : String) : Bool
        h_bytes = haystack.to_slice
        n_bytes = needle_lower.to_slice
        h_len = h_bytes.size
        n_len = n_bytes.size
        return false if n_len == 0 || h_len < n_len

        first_lo = n_bytes[0]
        first_hi = (first_lo >= 'a'.ord.to_u8 && first_lo <= 'z'.ord.to_u8) ? (first_lo - 32_u8) : first_lo
        limit = h_len - n_len
        i = 0
        while i <= limit
          b = h_bytes[i]
          if b == first_lo || b == first_hi
            matched = true
            j = 1
            while j < n_len
              hb = h_bytes[i + j]
              hb = hb + 32_u8 if hb >= 'A'.ord.to_u8 && hb <= 'Z'.ord.to_u8
              if hb != n_bytes[j]
                matched = false
                break
              end
              j += 1
            end
            return true if matched
          end
          i += 1
        end
        false
      end

      # Normalizes PostgreSQL catalog SQL syntax (used by `psql \dt`, `\dn`, `\d`,
      # pgAdmin, DBeaver, etc.) into standard SQL understood by Querious's parser:
      # - `OPERATOR(pg_catalog.~)` / `!~` / `~` / `~*` / `!~*` -> `pg_regex_[i]match(...)`
      # - `COLLATE pg_catalog.default` / `COLLATE "default"` -> stripped
      # - `pg_catalog.<udf>(` -> `<udf>(` for registered catalog helper UDFs
      # - `::pg_catalog.regtype` / `::regclass` -> `::text`
      def self.normalize_pg_sql(sql : String) : String
        result = sql

        # 1. Strip PostgreSQL COLLATE clauses (e.g. `COLLATE pg_catalog.default`)
        if contains_ascii_ci?(result, "collate")
          result = result.gsub(/\bCOLLATE\s+(?:pg_catalog\.)?(?:"default"|default|[A-Za-z_][A-Za-z0-9_"]*)/i, "")
        end

        # 2. Rewrite `OPERATOR(pg_catalog.~)` etc. into plain operator tokens
        if contains_ascii_ci?(result, "operator")
          result = result.gsub(/\bOPERATOR\s*\(\s*pg_catalog\.\s*(!~\*|~\*|!~|~)\s*\)/i) { |_, m| " #{m[1]} " }
        end

        # 3. Rewrite PostgreSQL regex operators (`expr !~* pat`, `expr ~* pat`, `expr !~ pat`, `expr ~ pat`)
        #    into calls to `pg_regex_match` / `pg_regex_imatch`.
        if result.includes?('~')
          lhs_re = %q{([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)}
          rhs_re = %q{('(?:[^']|'')*')}
          result = result.gsub(/#{lhs_re}\s*!~\*\s*#{rhs_re}/) { |_, m| "(NOT pg_regex_imatch(#{m[1]}, #{m[2]}))" }
          result = result.gsub(/#{lhs_re}\s*~\*\s*#{rhs_re}/) { |_, m| "pg_regex_imatch(#{m[1]}, #{m[2]})" }
          result = result.gsub(/#{lhs_re}\s*!~\s*#{rhs_re}/) { |_, m| "(NOT pg_regex_match(#{m[1]}, #{m[2]}))" }
          result = result.gsub(/#{lhs_re}\s*~\s*#{rhs_re}/) { |_, m| "pg_regex_match(#{m[1]}, #{m[2]})" }
        end

        # 4. Strip `pg_catalog.` qualifier from registered helper UDF calls
        if result.includes?('(') && contains_ascii_ci?(result, "pg_catalog.")
          result = result.gsub(/\bpg_catalog\.(pg_get_userbyid|pg_table_is_visible|pg_relation_is_visible|pg_type_is_visible|pg_relation_is_publishable|format_type|pg_encoding_to_char|quote_ident|pg_get_expr|obj_description|col_description|pg_table_size|array_to_string|pg_get_statisticsobjdef_columns|pg_get_constraintdef|pg_get_indexdef|pg_get_triggerdef|pg_get_ruledef)\s*\(/i) { |_, m| "#{m[1]}(" }
        end

        # 5. Rewrite PostgreSQL regtype/regclass/regnamespace/oid/schema-qualified casts
        if result.includes?("::")
          result = result.gsub(/::\s*(?:pg_catalog\.)?(?:regtype|regclass|regnamespace|regproc|regprocedure|regoper|regoperator|regconfig|regdictionary)\b/i, "::text")
          result = result.gsub(/::\s*(?:pg_catalog\.)?oid\b/i, "::int4")
          result = result.gsub(/::\s*pg_catalog\./i, "::")
        end

        # 6. Normalize string-quoted OID comparisons (`c.oid = '12345'`, `a.attrelid = '12345'`)
        if result.includes?('=') && result.includes?('\'')
          result = result.gsub(/\b((?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:oid|attrelid|relnamespace|indrelid|conrelid|confrelid|inhrelid|inhparent|tgrelid|polrelid|ev_class|adrelid|objoid|stxrelid|prrelid|prpubid))\s*=\s*'(\d+)'/i) { |_, m| "#{m[1]} = #{m[2]}" }
        end

        # 7. Simplify correlated `psql \d` scalar/array subqueries over empty/default catalog metadata
        #    (`pg_attrdef` defaults, non-default `pg_collation`, `pg_policy` role arrays, `pg_publication` attrs, and `= any(...)`).
        if result.includes?('(')
          if contains_ascii_ci?(result, "pg_attrdef")
            result = result.gsub(/\(\s*SELECT\s+pg_get_expr\s*\([^)]*\)\s+FROM\s+pg_catalog\.pg_attrdef\s+[^)]+\)/im, "CAST(NULL AS TEXT)")
          end
          if contains_ascii_ci?(result, "pg_collation")
            result = result.gsub(/\(\s*SELECT\s+[A-Za-z_][A-Za-z0-9_]*\.collname\s+FROM\s+pg_catalog\.pg_collation\s+[^)]+\)/im, "CAST(NULL AS TEXT)")
          end
          if contains_ascii_ci?(result, "array_to_string")
            result = result.gsub(/\barray_to_string\s*\(\s*array\s*\(\s*select\b[^;]+?\)\s*,\s*'[^']*'\s*\)/im, "CAST(NULL AS TEXT)")
          end
          if contains_ascii_ci?(result, "pr.prattrs")
            result = result.gsub(/\(\s*CASE\s+WHEN\s+pr\.prattrs\s+IS\s+NOT\s+NULL\s+THEN\s+\(\s*SELECT\s+string_agg\b.*?\)\s+ELSE\s+NULL\s+END\s*\)/im, "CAST(NULL AS TEXT)")
          end
          if contains_ascii_ci?(result, "any")
            result = result.gsub(/'[^']*'\s*=\s*any\s*\([^)]+\)/i, "false")
          end
        end

        result
      end

      FAST_CATALOG_QUERY_RE = /\ASELECT\s+(\*|[A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)\s+FROM\s+(information_schema\.tables|pg_catalog\.pg_tables|information_schema\.schemata|pg_catalog\.pg_namespace)(?:\s+WHERE\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'((?:[^']|'')*)')?(?:\s+ORDER\s+BY\s+([A-Za-z_][A-Za-z0-9_]*(?:\s+(?:ASC|DESC))?(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*(?:\s+(?:ASC|DESC))?)*))?\s*;?\z/i

      INFO_TABLES_COLS = {
        "table_catalog" => {0, OID_TEXT},
        "table_schema"  => {1, OID_TEXT},
        "table_name"    => {2, OID_TEXT},
        "table_type"    => {3, OID_TEXT},
      }
      INFO_TABLES_ALL = ["table_catalog", "table_schema", "table_name", "table_type"]

      PG_TABLES_COLS = {
        "schemaname"  => {0, OID_TEXT},
        "tablename"   => {1, OID_TEXT},
        "tableowner"  => {2, OID_TEXT},
        "tablespace"  => {3, OID_TEXT},
        "hasindexes"  => {4, OID_BOOL},
        "hasrules"    => {5, OID_BOOL},
        "hastriggers" => {6, OID_BOOL},
        "rowsecurity" => {7, OID_BOOL},
      }
      PG_TABLES_ALL = ["schemaname", "tablename", "tableowner", "tablespace", "hasindexes", "hasrules", "hastriggers", "rowsecurity"]

      INFO_SCHEMATA_COLS = {
        "catalog_name" => {0, OID_TEXT},
        "schema_name"  => {1, OID_TEXT},
        "schema_owner" => {2, OID_TEXT},
      }
      INFO_SCHEMATA_ALL = ["catalog_name", "schema_name", "schema_owner"]

      PG_NAMESPACE_COLS = {
        "oid"      => {0, OID_INT4},
        "nspname"  => {1, OID_TEXT},
        "nspowner" => {2, OID_INT4},
      }
      PG_NAMESPACE_ALL = ["oid", "nspname", "nspowner"]

      # Fast zero-fiber live catalog evaluation for simple single-table introspection
      # queries (`information_schema.tables`, `pg_catalog.pg_tables`,
      # `information_schema.schemata`, `pg_catalog.pg_namespace`).
      # Always reads `session.default_catalog` live so newly registered schemas/tables
      # are immediately visible. Returns `nil` to fall back to the full SQL engine
      # on any complex query, expression, alias, join, or unknown column.
      def self.try_fast_catalog_query(
        sql : String,
        session : Session,
      ) : MetaResult?
        trimmed = sql.strip
        return nil unless m = FAST_CATALOG_QUERY_RE.match(trimmed)

        select_str = m[1]
        table_ref = m[2].downcase
        where_col = m[3]?.try(&.downcase)
        where_val = m[4]?.try { |v| v.includes?("''") ? v.gsub("''", "'") : v }
        order_str = m[5]?

        col_map, all_cols = case table_ref
                            when "information_schema.tables"
                              {INFO_TABLES_COLS, INFO_TABLES_ALL}
                            when "pg_catalog.pg_tables"
                              {PG_TABLES_COLS, PG_TABLES_ALL}
                            when "information_schema.schemata"
                              {INFO_SCHEMATA_COLS, INFO_SCHEMATA_ALL}
                            when "pg_catalog.pg_namespace"
                              {PG_NAMESPACE_COLS, PG_NAMESPACE_ALL}
                            else
                              return nil
                            end

        # Resolve projected columns
        proj_names = if select_str == "*"
                       all_cols
                     else
                       select_str.split(',').map(&.strip.downcase)
                     end

        proj_indices = Array(Int32).new(proj_names.size)
        fields = Array(FieldDescription).new(proj_names.size)
        proj_names.each_with_index do |cname, idx|
          info = col_map[cname]?
          return nil unless info
          proj_indices << info[0]
          fields << FieldDescription.new(cname, info[1], (idx + 1).to_i16)
        end

        # Validate optional WHERE column
        where_idx = -1
        if wc = where_col
          winfo = col_map[wc]?
          return nil unless winfo
          return nil unless winfo[1] == OID_TEXT # only string equality fast-path
          where_idx = winfo[0]
        end

        # Validate optional ORDER BY columns
        order_specs = [] of {Int32, Bool, Int32} # {col_idx, desc?, oid}
        if os = order_str
          os.split(',') do |part|
            toks = part.strip.split
            return nil if toks.empty? || toks.size > 2
            oc = toks[0].downcase
            oinfo = col_map[oc]?
            return nil unless oinfo
            desc = toks.size == 2 && toks[1].compare("DESC", case_insensitive: true) == 0
            order_specs << {oinfo[0], desc, oinfo[1]}
          end
        end

        cat = session.default_catalog
        db_name = if info_sch = cat.schema?("information_schema").as?(InformationSchemaProvider)
                    info_sch.database_name
                  else
                    session.default_catalog_name
                  end
        owner = if info_sch = cat.schema?("information_schema").as?(InformationSchemaProvider)
                  info_sch.owner
                elsif pg_sch = cat.schema?("pg_catalog").as?(PgCatalogSchemaProvider)
                  pg_sch.owner
                else
                  "querious"
                end

        # Build live matching rows directly from `session.default_catalog`
        raw_rows = [] of Array(String?)
        case table_ref
        when "information_schema.tables"
          # Fast filter on table_schema if specified in WHERE
          if where_idx == 1 && (target_sch = where_val)
            if sch = cat.schema?(target_sch)
              ttype = system_schema?(target_sch) ? "VIEW" : "BASE TABLE"
              sch.table_names.sort.each do |tbl_name|
                next unless sch.table?(tbl_name)
                raw_rows << [db_name.as(String?), target_sch.as(String?), tbl_name.as(String?), ttype.as(String?)]
              end
            end
          else
            cat.schema_names.sort.each do |sch_name|
              sch = cat.schema?(sch_name)
              next unless sch
              ttype = system_schema?(sch_name) ? "VIEW" : "BASE TABLE"
              next if where_idx == 3 && ttype != where_val
              next if where_idx == 0 && db_name != where_val
              sch.table_names.sort.each do |tbl_name|
                next if where_idx == 2 && tbl_name != where_val
                next unless sch.table?(tbl_name)
                raw_rows << [db_name.as(String?), sch_name.as(String?), tbl_name.as(String?), ttype.as(String?)]
              end
            end
          end
        when "pg_catalog.pg_tables"
          cat.schema_names.sort.each do |sch_name|
            next if system_schema?(sch_name)
            next if where_idx == 0 && sch_name != where_val
            next if where_idx == 2 && owner != where_val
            next if where_idx == 3 # tablespace is always NULL
            sch = cat.schema?(sch_name)
            next unless sch
            sch.table_names.sort.each do |tbl_name|
              next if where_idx == 1 && tbl_name != where_val
              next unless sch.table?(tbl_name)
              raw_rows << [
                sch_name.as(String?),
                tbl_name.as(String?),
                owner.as(String?),
                nil.as(String?),
                "f".as(String?),
                "f".as(String?),
                "f".as(String?),
                "f".as(String?),
              ]
            end
          end
        when "information_schema.schemata"
          cat.schema_names.sort.each do |sch_name|
            next if where_idx == 0 && db_name != where_val
            next if where_idx == 1 && sch_name != where_val
            next if where_idx == 2 && owner != where_val
            raw_rows << [db_name.as(String?), sch_name.as(String?), owner.as(String?)]
          end
        when "pg_catalog.pg_namespace"
          cat.schema_names.sort.each do |sch_name|
            next if where_idx == 1 && sch_name != where_val
            raw_rows << [namespace_oid(sch_name).to_s.as(String?), sch_name.as(String?), DEFAULT_OWNER_OID.to_s.as(String?)]
          end
        end

        # Sort if requested (only when > 1 row)
        if !order_specs.empty? && raw_rows.size > 1
          raw_rows.sort! do |a, b|
            cmp = 0
            order_specs.each do |(cidx, desc, oid)|
              va = a[cidx]
              vb = b[cidx]
              c = if va.nil? && vb.nil?
                    0
                  elsif va.nil?
                    1
                  elsif vb.nil?
                    -1
                  elsif oid == OID_INT4
                    va.to_i32 <=> vb.to_i32
                  else
                    va <=> vb
                  end
              c = -c if desc
              if c != 0
                cmp = c
                break
              end
            end
            cmp
          end
        end

        out_rows = Array(Array(String?)).new(raw_rows.size) do |r_idx|
          src = raw_rows[r_idx]
          Array(String?).new(proj_indices.size) { |p_idx| src[proj_indices[p_idx]] }
        end

        MetaResult.new(fields, out_rows, "SELECT #{out_rows.size}")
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

      private def self.register_helper_udfs(session : Querious::Session, owner : String = "querious") : Nil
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

        unless session.udf?("pg_relation_is_visible")
          session.register_udf("pg_relation_is_visible", Columnar::DataType.boolean, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            Columnar::BooleanArray.from_values(Array(Bool).new(len, true), pool: pool)
          end
        end

        unless session.udf?("pg_type_is_visible")
          session.register_udf("pg_type_is_visible", Columnar::DataType.boolean, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            Columnar::BooleanArray.from_values(Array(Bool).new(len, true), pool: pool)
          end
        end

        unless session.udf?("pg_relation_is_publishable")
          session.register_udf("pg_relation_is_publishable", Columnar::DataType.boolean, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            Columnar::BooleanArray.from_values(Array(Bool).new(len, false), pool: pool)
          end
        end

        unless session.udf?("pg_get_userbyid")
          owner_name = owner
          session.register_udf("pg_get_userbyid", Columnar::DataType.utf8_view, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            Columnar::Utf8ViewArray.from_values(Array(String).new(len, owner_name), pool: pool)
          end
        end

        {"pg_get_expr", "pg_get_statisticsobjdef_columns", "pg_get_constraintdef", "pg_get_indexdef", "pg_get_triggerdef", "pg_get_ruledef", "obj_description", "col_description"}.each do |fn_name|
          unless session.udf?(fn_name)
            session.register_udf(fn_name, Columnar::DataType.utf8_view, nullable: true) do |args, pool|
              len = args.empty? ? 1 : args[0].length
              Columnar::Utf8ViewArray.from_nullable(Array(String?).new(len, nil), pool: pool)
            end
          end
        end

        unless session.udf?("pg_table_size")
          session.register_udf("pg_table_size", Columnar::DataType.int64, nullable: false) do |args, pool|
            len = args.empty? ? 1 : args[0].length
            Columnar::Int64Array.from_values(Array(Int64).new(len, 0_i64), pool: pool)
          end
        end

        unless session.udf?("pg_regex_match")
          session.register_udf("pg_regex_match", Columnar::DataType.boolean, nullable: true) do |args, pool|
            eval_pg_regex(args, pool, case_insensitive: false)
          end
        end

        unless session.udf?("pg_regex_imatch")
          session.register_udf("pg_regex_imatch", Columnar::DataType.boolean, nullable: true) do |args, pool|
            eval_pg_regex(args, pool, case_insensitive: true)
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

      private def self.eval_pg_regex(
        args : Array(Columnar::ColumnArray),
        pool : Columnar::MemoryPool,
        case_insensitive : Bool,
      ) : Columnar::BooleanArray
        raise ArgumentError.new("pg_regex_match expects 2 arguments") unless args.size == 2
        lhs = args[0]
        rhs = args[1]
        len = lhs.length
        opts = case_insensitive ? Regex::Options::IGNORE_CASE : Regex::Options::None
        cached_pat : String? = nil
        cached_re : Regex? = nil
        vals = Array(Bool?).new(len) do |i|
          if lhs.null?(i) || rhs.null?(i)
            nil
          elsif lhs.is_a?(Columnar::Utf8ViewArray) && rhs.is_a?(Columnar::Utf8ViewArray)
            s = String.new(lhs.raw_bytes(i))
            pat = String.new(rhs.raw_bytes(i))
            re = if cached_pat == pat && (r = cached_re)
                   r
                 else
                   cached_pat = pat
                   cached_re = Regex.new(pat, opts)
                 end
            re.matches?(s)
          else
            false
          end
        end
        Columnar::BooleanArray.from_nullable(vals, pool: pool)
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
          Columnar::Field.new("relam", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("relchecks", Columnar::DataType.int16, nullable: false),
          Columnar::Field.new("relhasindex", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("relhasrules", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("relhastriggers", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("relrowsecurity", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("relforcerowsecurity", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("relispartition", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("reltablespace", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("reloftype", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("relpersistence", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("relreplident", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("reltoastrelid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("relpartbound", Columnar::DataType.utf8_view, nullable: true),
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

            n = oids.size
            next nil if n == 0

            cols = Array(Columnar::ColumnArray).new(18)
            begin
              cols << Columnar::Int32Array.from_values(oids, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(relnames, pool: pool)
              cols << Columnar::Int32Array.from_values(relnamespaces, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(relkinds, pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, DEFAULT_OWNER_OID), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, 2_i32), pool: pool)
              cols << Columnar::Int16Array.from_values(Array(Int16).new(n, 0_i16), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, 0_i32), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, 0_i32), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(n, "p"), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(n, "d"), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, 0_i32), pool: pool)
              cols << Columnar::Utf8ViewArray.from_nullable(Array(String?).new(n, nil), pool: pool)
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
          Columnar::Field.new("atttypmod", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("atthasdef", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("attcollation", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("attidentity", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("attgenerated", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("attstorage", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("attcompression", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("attstattarget", Columnar::DataType.int32, nullable: false),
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

            n = attnames.size
            next nil if n == 0

            cols = Array(Columnar::ColumnArray).new(14)
            begin
              cols << Columnar::Int32Array.from_values(attrelids, pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(attnames, pool: pool)
              cols << Columnar::Int32Array.from_values(atttypids, pool: pool)
              cols << Columnar::Int16Array.from_values(attnums, pool: pool)
              cols << Columnar::BooleanArray.from_values(attnotnulls, pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, -1_i32), pool: pool)
              cols << Columnar::BooleanArray.from_values(Array(Bool).new(n, false), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, 0_i32), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(n, ""), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(n, ""), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(n, "x"), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(Array(String).new(n, ""), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(n, -1_i32), pool: pool)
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
          Columnar::Field.new("typcollation", Columnar::DataType.int32, nullable: false),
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
            cols = Array(Columnar::ColumnArray).new(6)
            begin
              cols << Columnar::Int32Array.from_values(PG_TYPES.map(&.[0]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(PG_TYPES.map(&.[1]), pool: pool)
              cols << Columnar::Int32Array.from_values(PG_TYPES.map(&.[2]), pool: pool)
              cols << Columnar::Int16Array.from_values(PG_TYPES.map(&.[3]), pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(PG_TYPES.map(&.[4]), pool: pool)
              cols << Columnar::Int32Array.from_values(Array(Int32).new(PG_TYPES.size, 0_i32), pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_am` table (access methods, used by `psql \dt` and `\d`).
      class PgAmTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("amname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("amtype", Columnar::DataType.utf8_view, nullable: false),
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
          Metrics::VirtualTableExec.new("pg_catalog.pg_am", SCHEMA, projection, fetch) do |pool|
            cols = Array(Columnar::ColumnArray).new(3)
            begin
              cols << Columnar::Int32Array.from_values([2_i32], pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(["heap"], pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(["t"], pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_roles` table.
      class PgRolesTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("rolname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("rolsuper", Columnar::DataType.boolean, nullable: false),
          Columnar::Field.new("rolcanlogin", Columnar::DataType.boolean, nullable: false),
        ])

        @owner : String

        def initialize(@owner : String)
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
          owner = @owner
          Metrics::VirtualTableExec.new("pg_catalog.pg_roles", SCHEMA, projection, fetch) do |pool|
            cols = Array(Columnar::ColumnArray).new(4)
            begin
              cols << Columnar::Int32Array.from_values([DEFAULT_OWNER_OID], pool: pool)
              cols << Columnar::Utf8ViewArray.from_values([owner], pool: pool)
              cols << Columnar::BooleanArray.from_values([true], pool: pool)
              cols << Columnar::BooleanArray.from_values([true], pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Virtual `pg_catalog.pg_collation` table.
      class PgCollationTable
        include TableProvider

        SCHEMA = Columnar::Schema.new([
          Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
          Columnar::Field.new("collname", Columnar::DataType.utf8_view, nullable: false),
          Columnar::Field.new("collnamespace", Columnar::DataType.int32, nullable: false),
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
          Metrics::VirtualTableExec.new("pg_catalog.pg_collation", SCHEMA, projection, fetch) do |pool|
            cols = Array(Columnar::ColumnArray).new(3)
            begin
              cols << Columnar::Int32Array.from_values([100_i32], pool: pool)
              cols << Columnar::Utf8ViewArray.from_values(["default"], pool: pool)
              cols << Columnar::Int32Array.from_values([PG_CATALOG_OID], pool: pool)
              Columnar::RecordBatch.new(SCHEMA, cols)
            rescue ex
              cols.each(&.release)
              raise ex
            end
          end
        end
      end

      # Empty virtual catalog table (used for `pg_attrdef`, `pg_index`, `pg_constraint`,
      # `pg_inherits`, `pg_trigger`, `pg_policy`, `pg_rewrite`, `pg_description`).
      class EmptyCatalogTable
        include TableProvider

        @name : String
        @schema : Columnar::Schema

        def initialize(@name : String, @schema : Columnar::Schema)
        end

        def schema : Columnar::Schema
          @schema
        end

        def boundedness : Boundedness
          Boundedness::Bounded
        end

        def scan(
          projection : Array(Int32)?,
          filters : Array(LogicalExpr),
          fetch : Int64?,
        ) : ExecutionPlan
          Metrics::VirtualTableExec.new(@name, @schema, projection, fetch) { |_| nil }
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

        getter database_name : String
        getter owner : String
        @tables : Hash(String, TableProvider)

        def initialize(session : Session, @database_name : String, @owner : String)
          @tables = {
            "tables"   => InformationSchemaTablesTable.new(session, @database_name).as(TableProvider),
            "columns"  => InformationSchemaColumnsTable.new(session, @database_name).as(TableProvider),
            "schemata" => InformationSchemaSchemataTable.new(session, @database_name, @owner).as(TableProvider),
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

        getter database_name : String
        getter owner : String
        @tables : Hash(String, TableProvider)

        def initialize(session : Session, @database_name : String, @owner : String)
          @tables = {
            "pg_tables"      => PgTablesTable.new(session, @owner).as(TableProvider),
            "pg_namespace"   => PgNamespaceTable.new(session).as(TableProvider),
            "pg_class"       => PgClassTable.new(session).as(TableProvider),
            "pg_attribute"   => PgAttributeTable.new(session).as(TableProvider),
            "pg_type"        => PgTypeTable.new.as(TableProvider),
            "pg_database"    => PgDatabaseTable.new(@database_name).as(TableProvider),
            "pg_am"          => PgAmTable.new.as(TableProvider),
            "pg_roles"       => PgRolesTable.new(@owner).as(TableProvider),
            "pg_collation"   => PgCollationTable.new.as(TableProvider),
            "pg_attrdef"     => EmptyCatalogTable.new("pg_catalog.pg_attrdef", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("adrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("adnum", Columnar::DataType.int16, nullable: false),
              Columnar::Field.new("adbin", Columnar::DataType.utf8_view, nullable: true),
            ])).as(TableProvider),
            "pg_index"       => EmptyCatalogTable.new("pg_catalog.pg_index", Columnar::Schema.new([
              Columnar::Field.new("indexrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("indrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("indnatts", Columnar::DataType.int16, nullable: false),
              Columnar::Field.new("indisunique", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("indisprimary", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("indisvalid", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("indisclustered", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("indisreplident", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("indoption", Columnar::DataType.utf8_view, nullable: true),
            ])).as(TableProvider),
            "pg_constraint"  => EmptyCatalogTable.new("pg_catalog.pg_constraint", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("conname", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("connamespace", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("contype", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("conrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("confrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("conindid", Columnar::DataType.int32, nullable: false),
            ])).as(TableProvider),
            "pg_inherits"    => EmptyCatalogTable.new("pg_catalog.pg_inherits", Columnar::Schema.new([
              Columnar::Field.new("inhrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("inhparent", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("inhseqno", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("inhdetachpending", Columnar::DataType.boolean, nullable: false),
            ])).as(TableProvider),
            "pg_trigger"     => EmptyCatalogTable.new("pg_catalog.pg_trigger", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("tgrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("tgname", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("tgisinternal", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("tgenabled", Columnar::DataType.utf8_view, nullable: false),
            ])).as(TableProvider),
            "pg_policy"      => EmptyCatalogTable.new("pg_catalog.pg_policy", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("polname", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("polrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("polcmd", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("polpermissive", Columnar::DataType.boolean, nullable: false),
              Columnar::Field.new("polroles", Columnar::DataType.utf8_view, nullable: true),
              Columnar::Field.new("polqual", Columnar::DataType.utf8_view, nullable: true),
              Columnar::Field.new("polwithcheck", Columnar::DataType.utf8_view, nullable: true),
            ])).as(TableProvider),
            "pg_rewrite"     => EmptyCatalogTable.new("pg_catalog.pg_rewrite", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("rulename", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("ev_class", Columnar::DataType.int32, nullable: false),
            ])).as(TableProvider),
            "pg_description" => EmptyCatalogTable.new("pg_catalog.pg_description", Columnar::Schema.new([
              Columnar::Field.new("objoid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("classoid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("objsubid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("description", Columnar::DataType.utf8_view, nullable: true),
            ])).as(TableProvider),
            "pg_statistic_ext" => EmptyCatalogTable.new("pg_catalog.pg_statistic_ext", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("stxrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("stxnamespace", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("stxname", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("stxkind", Columnar::DataType.utf8_view, nullable: true),
              Columnar::Field.new("stxstattarget", Columnar::DataType.int32, nullable: false),
            ])).as(TableProvider),
            "pg_publication" => EmptyCatalogTable.new("pg_catalog.pg_publication", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("pubname", Columnar::DataType.utf8_view, nullable: false),
              Columnar::Field.new("puballtables", Columnar::DataType.boolean, nullable: false),
            ])).as(TableProvider),
            "pg_publication_rel" => EmptyCatalogTable.new("pg_catalog.pg_publication_rel", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("prpubid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("prrelid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("prqual", Columnar::DataType.utf8_view, nullable: true),
              Columnar::Field.new("prattrs", Columnar::DataType.utf8_view, nullable: true),
            ])).as(TableProvider),
            "pg_publication_namespace" => EmptyCatalogTable.new("pg_catalog.pg_publication_namespace", Columnar::Schema.new([
              Columnar::Field.new("oid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("pnpubid", Columnar::DataType.int32, nullable: false),
              Columnar::Field.new("pnnspid", Columnar::DataType.int32, nullable: false),
            ])).as(TableProvider),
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
