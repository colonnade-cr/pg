require "pgwire"
require "sync"
require "queryflow-engine"
require "queryflow-metrics"

# Arrow schema conversion extension on `::PgWire::FieldDescription`.
struct ::PgWire::FieldDescription
  # Builds PostgreSQL `FieldDescription` entries for every field in `schema`,
  # mapping Arrow types to PostgreSQL OIDs and applying optional `result_formats`.
  def self.from_schema(
    schema : Arrow::Schema,
    result_formats : Array(Int16) | Array(::PgWire::FormatCode) | Nil = nil,
  ) : Array(::PgWire::FieldDescription)
    Array(::PgWire::FieldDescription).new(schema.size) do |idx|
      field = schema[idx]
      oid = QueryFlow::PG.type_oid(field.data_type)
      fmt = QueryFlow::PG::Wire.resolve_format_code(result_formats, idx)
      new(
        name: field.name,
        type_oid: oid,
        attr_num: (idx + 1).to_i16,
        table_oid: 0_i32,
        type_size: ::PgWire.oid_size(oid),
        type_modifier: -1_i32,
        format_code: fmt,
      )
    end
  end
end

module QueryFlow
  # Pure-Crystal PostgreSQL Wire Protocol v3.0 server (`Server`), wire client
  # (`WireClient`), Arrow-to-DataRow codec helpers (`Wire`), and dynamic
  # `pg_catalog` / `information_schema` layer (`PgCatalog`), built on `Qard/pgwire.cr`.
  #
  # ```
  # require "queryflow-pg"
  #
  # session = QueryFlow::Session.new
  # server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 5433)
  # server.start
  #
  # client = QueryFlow::PG::WireClient.connect("127.0.0.1", server.port, ssl_negotiate: false)
  # cols, rows = client.simple_query("SELECT 1 + 1 AS two")
  # client.close
  # server.stop
  # ```
  module PG
    # PostgreSQL wire protocol v3.0 startup version number (`196608`).
    PROTOCOL_VERSION_3 = ::PgWire::PROTOCOL_VERSION_3
    # SSL negotiation startup request code (`80877103`).
    SSL_REQUEST_CODE = ::PgWire::SSL_REQUEST_CODE
    # Query cancellation startup request code (`80877102`).
    CANCEL_REQUEST_CODE = ::PgWire::CANCEL_REQUEST_CODE

    # Unspecified PostgreSQL type OID (`0`).
    OID_UNKNOWN = ::PgWire::OID_UNKNOWN
    # PostgreSQL `bool` type OID (`16`).
    OID_BOOL = ::PgWire::OID_BOOL
    # PostgreSQL `bytea` type OID (`17`).
    OID_BYTEA = ::PgWire::OID_BYTEA
    # PostgreSQL `int8` (`bigint`) type OID (`20`).
    OID_INT8 = ::PgWire::OID_INT8
    # PostgreSQL `int2` (`smallint`) type OID (`21`).
    OID_INT2 = ::PgWire::OID_INT2
    # PostgreSQL `int4` (`integer`) type OID (`23`).
    OID_INT4 = ::PgWire::OID_INT4
    # PostgreSQL `text` type OID (`25`).
    OID_TEXT = ::PgWire::OID_TEXT
    # PostgreSQL `float4` (`real`) type OID (`700`).
    OID_FLOAT4 = ::PgWire::OID_FLOAT4
    # PostgreSQL `float8` (`double precision`) type OID (`701`).
    OID_FLOAT8 = ::PgWire::OID_FLOAT8
    # PostgreSQL `date` type OID (`1082`).
    OID_DATE = ::PgWire::OID_DATE
    # PostgreSQL `timestamp` (without time zone) type OID (`1114`).
    OID_TIMESTAMP = ::PgWire::OID_TIMESTAMP
    # PostgreSQL `timestamptz` (with time zone) type OID (`1184`).
    OID_TIMESTAMPTZ = ::PgWire::OID_TIMESTAMPTZ
    # PostgreSQL `numeric` type OID (`1700`).
    OID_NUMERIC = ::PgWire::OID_NUMERIC

    # Authentication success sub-code (`0`).
    AUTH_OK = ::PgWire::AUTH_OK
    # Cleartext password authentication request sub-code (`3`).
    AUTH_CLEARTEXT_PASSWORD = ::PgWire::AUTH_CLEARTEXT_PASSWORD

    # Column description alias backed directly by `::PgWire::FieldDescription`.
    alias FieldDescription = ::PgWire::FieldDescription

    # Maps a QueryFlow `Arrow::DataType` to its PostgreSQL wire type OID.
    #
    # ```
    # QueryFlow::PG.type_oid(Arrow::DataType.int64)     # => 20
    # QueryFlow::PG.type_oid(Arrow::DataType.utf8_view) # => 25
    # ```
    def self.type_oid(data_type : Arrow::DataType) : Int32
      case data_type.kind
      when .boolean?
        OID_BOOL
      when .int8?, .int16?, .uint8?
        OID_INT2
      when .int32?, .uint16?
        OID_INT4
      when .int64?, .uint32?, .uint64?, .duration?
        OID_INT8
      when .float32?
        OID_FLOAT4
      when .float64?
        OID_FLOAT8
      when .utf8_view?
        OID_TEXT
      when .binary_view?
        OID_BYTEA
      when .date32?
        OID_DATE
      when .timestamp?
        data_type.timezone ? OID_TIMESTAMPTZ : OID_TIMESTAMP
      when .decimal128?
        OID_NUMERIC
      else
        OID_TEXT
      end
    end

    # Maps a PostgreSQL type OID to its fixed `typlen` (`-1` for variable-length).
    def self.oid_size(oid : Int32) : Int16
      ::PgWire.oid_size(oid)
    end

    # Maps a QueryFlow `Arrow::DataType` to its PostgreSQL `typlen`.
    def self.type_size(data_type : Arrow::DataType) : Int16
      oid_size(type_oid(data_type))
    end

    # Structured PostgreSQL `ErrorResponse` exception raised by `WireClient`.
    class QueryError < QueryFlow::Error
      # PostgreSQL error severity (e.g. `"ERROR"` or `"FATAL"`).
      getter severity : String
      # Five-character SQLSTATE code (e.g. `"42601"` for syntax error).
      getter sqlstate : String
      # Human-readable error message returned by the server.
      getter server_message : String

      # Creates a `QueryError` from PostgreSQL `ErrorResponse` fields.
      def initialize(@severity : String, @sqlstate : String, @server_message : String)
        super("PG #{@severity} [#{@sqlstate}]: #{@server_message}")
      end
    end

    # Thin compatibility facade over `::PgWire::Codec` plus zero-allocation
    # `Arrow::RecordBatch` -> PostgreSQL `DataRow` streaming encoders.
    #
    # ```
    # buf = IO::Memory.new
    # QueryFlow::PG::Wire.write_command_complete(buf, "SELECT 1")
    # buf.rewind
    # tag, payload = QueryFlow::PG::Wire.read_typed_message(buf).not_nil!
    # tag # => 'C'
    # ```
    module Wire
      extend self

      # Maximum permitted wire message payload size in bytes.
      MAX_MESSAGE_BYTES = ::PgWire::Codec::MAX_MESSAGE_BYTES
      # Days between the Unix epoch (1970-01-01) and PostgreSQL epoch (2000-01-01).
      PG_EPOCH_UNIX_DAYS = ::PgWire::PG_EPOCH_UNIX_DAYS
      # Microseconds between the Unix epoch (1970-01-01) and PostgreSQL epoch (2000-01-01).
      PG_EPOCH_UNIX_MICROS = ::PgWire::PG_EPOCH_UNIX_MICROS
      # Wire encoding of a `NULL` column value (`-1` big-endian `Int32`).
      NULL_CELL_BYTES = ::PgWire::Codec::NULL_CELL_BYTES
      # :nodoc:
      BOOL_TRUE_BYTES = StaticArray[0x00_u8, 0x00_u8, 0x00_u8, 0x01_u8, 't'.ord.to_u8]
      # :nodoc:
      BOOL_FALSE_BYTES = StaticArray[0x00_u8, 0x00_u8, 0x00_u8, 0x01_u8, 'f'.ord.to_u8]
      # :nodoc:
      ZERO_LEN_BYTES = StaticArray[0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]

      # Reads a NUL-terminated UTF-8 C string from `io`.
      def read_cstring(io : IO) : String
        ::PgWire::Codec.read_cstring(io)
      end

      # Writes `value` followed by a NUL terminator byte to `io`.
      def write_cstring(io : IO, value : String) : Nil
        ::PgWire::Codec.write_cstring(io, value)
      end

      # Reads an untyped PostgreSQL startup/SSL/cancel packet from `io`, returning
      # `{code, payload}` or `nil` on clean EOF.
      def read_startup_packet(io : IO) : {Int32, Bytes}?
        ::PgWire::Codec.read_startup_packet(io)
      end

      # Parses NUL-delimited `key => value` startup parameters from `payload`.
      def parse_startup_params(payload : Bytes) : Hash(String, String)
        ::PgWire::Codec.parse_startup_params(payload)
      end

      # Reads a single typed PostgreSQL wire message `{tag, payload}` from `io`,
      # enforcing `max_message_bytes`, or returns `nil` on EOF.
      def read_typed_message(io : IO, max_message_bytes : Int32 = MAX_MESSAGE_BYTES) : {Char, Bytes}?
        ::PgWire::Codec.read_message(io, max_message_bytes)
      end

      # Reads a typed PostgreSQL wire message from `io` into reusable buffer `scratch`,
      # returning `{tag, payload_slice, updated_scratch}` or `nil` on EOF.
      def read_typed_message_into(io : IO, scratch : Bytes, max_message_bytes : Int32 = MAX_MESSAGE_BYTES) : {Char, Bytes, Bytes}?
        ::PgWire::Codec.read_message_into(io, scratch, max_message_bytes)
      end

      # Writes a framed PostgreSQL wire message with tag `type` and body `payload` to `io`.
      def write_message(io : IO, type : Char, payload : Bytes = Bytes.empty) : Nil
        ::PgWire::Codec.write_message(io, type, payload)
      end

      # Writes a framed PostgreSQL wire message with tag `type`, yielding a temporary
      # `IO::Memory` buffer to assemble the payload.
      def write_message(io : IO, type : Char, & : IO::Memory ->) : Nil
        ::PgWire::Codec.write_message(io, type) { |buf| yield buf }
      end

      # Writes a `RowDescription` (`'T'`) message for `fields` to `io`.
      def write_row_description(io : IO, fields : Array(FieldDescription)) : Nil
        ::PgWire::Codec.write_row_description(io, fields)
      end

      # Writes a `RowDescription` (`'T'`) message derived from Arrow `schema` and
      # optional per-column `result_formats` to `io`.
      def write_row_description(
        io : IO,
        schema : Arrow::Schema,
        result_formats : Array(Int16) | Array(::PgWire::FormatCode) | Nil = nil,
      ) : Nil
        ::PgWire::Codec.write_row_description(io, FieldDescription.from_schema(schema, result_formats))
      end

      # Writes a text-encoded `DataRow` (`'D'`) message for nullable string `values` to `io`.
      def write_data_row_strings(io : IO, values : Array(String?)) : Nil
        ::PgWire::Codec.write_data_row_strings(io, values)
      end

      # Writes a `CommandComplete` (`'C'`) message with command `tag` to `io`.
      def write_command_complete(io : IO, tag : String) : Nil
        ::PgWire::Codec.write_command_complete(io, tag)
      end

      # Writes an `ErrorResponse` (`'E'`) message with `message`, `sqlstate`, and `severity` to `io`.
      def write_error_response(
        io : IO,
        message : String,
        sqlstate : String = "42000",
        severity : String = "ERROR",
      ) : Nil
        ::PgWire::Codec.write_error_response(io, message, sqlstate, severity)
      end

      # Decodes a `RowDescription` (`'T'`) payload into `Array(FieldDescription)`.
      def parse_row_description(payload : Bytes) : Array(FieldDescription)
        ::PgWire::Codec.parse_row_description(payload)
      end

      # Decodes a text `DataRow` (`'D'`) payload into `Array(String?)`.
      def parse_data_row(payload : Bytes) : Array(String?)
        ::PgWire::Codec.parse_data_row_strings(payload)
      end

      # Decodes a `ParameterDescription` (`'t'`) payload into parameter type OIDs.
      def parse_parameter_description(payload : Bytes) : Array(Int32)
        ::PgWire::Codec.parse_parameter_description(payload)
      end

      # Decodes an `ErrorResponse` (`'E'`) payload into a `QueryError`.
      def parse_error_response(payload : Bytes) : QueryError
        err = ::PgWire::Codec.parse_error_response(payload)
        QueryError.new(err.severity, err.sqlstate, err.server_message)
      end

      # Resolves the PostgreSQL format code (`0` = text, `1` = binary) for `col_idx`
      # from an `Array(Int16)` format specification per PostgreSQL Bind rules.
      @[AlwaysInline]
      def resolve_format_code(result_formats : Array(Int16)?, col_idx : Int32) : Int16
        return 0_i16 unless fmts = result_formats
        return 0_i16 if fmts.empty?
        return fmts[0] if fmts.size == 1
        col_idx < fmts.size ? fmts[col_idx] : 0_i16
      end

      # Resolves the PostgreSQL format code (`0` = text, `1` = binary) for `col_idx`
      # from an `Array(::PgWire::FormatCode)` format specification.
      @[AlwaysInline]
      def resolve_format_code(result_formats : Array(::PgWire::FormatCode)?, col_idx : Int32) : Int16
        ::PgWire::Codec.resolve_format_code(result_formats, col_idx).value
      end

      # Column encoding kind hoisted once per batch to avoid per-cell union dispatch.
      private enum CellEncKind : UInt8
        # Text encoding for `Arrow::BooleanArray` (`"t"` / `"f"`).
        BoolText
        # Text encoding for `Arrow::Utf8ViewArray`.
        Utf8Text
        # Text encoding for signed 64-bit `Arrow::Int64Array`.
        Int64Text
        # Text encoding for signed 32-bit `Arrow::Int32Array`.
        Int32Text
        # Text encoding for signed 16-bit `Arrow::Int16Array`.
        Int16Text
        # Text encoding for signed 8-bit `Arrow::Int8Array`.
        Int8Text
        # Text encoding for unsigned 64-bit `Arrow::UInt64Array`.
        Uint64Text
        # Text encoding for unsigned 32-bit `Arrow::UInt32Array`.
        Uint32Text
        # Text encoding for unsigned 16-bit `Arrow::UInt16Array`.
        Uint16Text
        # Text encoding for unsigned 8-bit `Arrow::UInt8Array`.
        Uint8Text
        # Text encoding for 64-bit `Arrow::Float64Array`.
        Float64Text
        # Text encoding for 32-bit `Arrow::Float32Array`.
        Float32Text
        # Text encoding for `Date32` columns (`YYYY-MM-DD`).
        Date32Text
        # Text encoding for `Timestamp` columns (`YYYY-MM-DD HH:MM:SS[.ffffff]`).
        TimestampText
        # Binary wire format encoding fallback dispatched through `write_column_cell_binary`.
        BinaryGeneric
      end

      # Pre-resolved per-column encoding metadata hoisted once per `Arrow::RecordBatch`.
      private struct ColEncoder
        # Unwrapped underlying `Arrow::ColumnArray` (stripping `ConstantArray` wrappers).
        getter col : Arrow::ColumnArray
        # Pre-computed cell encoder tag for `#col`.
        getter kind : CellEncKind
        # Returns `true` if the column was wrapped in `Arrow::ConstantArray` (always index row `0`).
        getter? is_const : Bool
        # Returns `true` if `#col` has a validity bitmap and requires null checks.
        getter? has_nulls : Bool

        # Creates a `ColEncoder` for one batch column.
        def initialize(@col : Arrow::ColumnArray, @kind : CellEncKind, @is_const : Bool, @has_nulls : Bool)
        end
      end

      # Builds one `ColEncoder` per column in `cols`, hoisting format-code and type dispatch out of the row loop.
      private def build_col_encoders(
        cols : Array(Arrow::ColumnArray),
        result_formats : Array(Int16) | Array(::PgWire::FormatCode) | Nil,
      ) : Array(ColEncoder)
        Array(ColEncoder).new(cols.size) do |col_idx|
          raw_col = cols[col_idx]
          is_const = false
          eff_col = raw_col
          while eff_col.is_a?(Arrow::ConstantArray)
            is_const = true
            eff_col = eff_col.value
          end
          has_nulls = !eff_col.validity.nil?
          fmt = resolve_format_code(result_formats, col_idx)
          kind = if fmt == 1_i16
                   CellEncKind::BinaryGeneric
                 else
                   case eff_col
                   when Arrow::BooleanArray  then CellEncKind::BoolText
                   when Arrow::Utf8ViewArray then CellEncKind::Utf8Text
                   when Arrow::Int64Array
                     eff_col.data_type.kind.timestamp? ? CellEncKind::TimestampText : CellEncKind::Int64Text
                   when Arrow::Int32Array
                     eff_col.data_type.kind.date32? ? CellEncKind::Date32Text : CellEncKind::Int32Text
                   when Arrow::Int16Array   then CellEncKind::Int16Text
                   when Arrow::Int8Array    then CellEncKind::Int8Text
                   when Arrow::UInt64Array  then CellEncKind::Uint64Text
                   when Arrow::UInt32Array  then CellEncKind::Uint32Text
                   when Arrow::UInt16Array  then CellEncKind::Uint16Text
                   when Arrow::UInt8Array   then CellEncKind::Uint8Text
                   when Arrow::Float64Array then CellEncKind::Float64Text
                   when Arrow::Float32Array then CellEncKind::Float32Text
                   else
                     raise UnsupportedError.new("PG wire text encoding does not support #{eff_col.class}")
                   end
                 end
          ColEncoder.new(eff_col, kind, is_const, has_nulls)
        end
      end

      # Writes a big-endian 32-bit signed integer `val` to `buf`.
      @[AlwaysInline]
      private def write_be32(buf : IO::Memory, val : Int32) : Nil
        b = uninitialized UInt8[4]
        IO::ByteFormat::BigEndian.encode(val, b.to_slice)
        buf.write(b.to_slice)
      end

      # Writes a length-prefixed PostgreSQL text cell for signed 64-bit integer `val` without heap allocation.
      @[AlwaysInline]
      private def write_i64_text_cell(out_buf : IO::Memory, val : Int64) : Nil
        tmp = uninitialized UInt8[28]
        pos = 28
        neg = val < 0
        u = neg ? (0_u64 &- val.to_u64!) : val.to_u64!
        if u == 0_u64
          pos -= 1
          tmp[pos] = '0'.ord.to_u8
        else
          while u > 0_u64
            pos -= 1
            tmp[pos] = ('0'.ord.to_u8 + (u % 10_u64).to_u8)
            u //= 10_u64
          end
        end
        if neg
          pos -= 1
          tmp[pos] = '-'.ord.to_u8
        end
        digits_len = 28 - pos
        hdr_pos = pos - 4
        IO::ByteFormat::BigEndian.encode(digits_len.to_i32, tmp.to_slice[hdr_pos, 4])
        out_buf.write(tmp.to_slice[hdr_pos, digits_len + 4])
      end

      # Writes a length-prefixed PostgreSQL text cell for unsigned 64-bit integer `val` without heap allocation.
      @[AlwaysInline]
      private def write_u64_text_cell(out_buf : IO::Memory, val : UInt64) : Nil
        tmp = uninitialized UInt8[28]
        pos = 28
        u = val
        if u == 0_u64
          pos -= 1
          tmp[pos] = '0'.ord.to_u8
        else
          while u > 0_u64
            pos -= 1
            tmp[pos] = ('0'.ord.to_u8 + (u % 10_u64).to_u8)
            u //= 10_u64
          end
        end
        digits_len = 28 - pos
        hdr_pos = pos - 4
        IO::ByteFormat::BigEndian.encode(digits_len.to_i32, tmp.to_slice[hdr_pos, 4])
        out_buf.write(tmp.to_slice[hdr_pos, digits_len + 4])
      end

      # Appends a complete PostgreSQL `DataRow` (`'D'`) wire message for `phys_row` into `out_buf`.
      @[AlwaysInline]
      private def write_encoded_row(
        out_buf : IO::Memory,
        cell_buf : IO::Memory,
        encoders : Array(ColEncoder),
        phys_row : Int32,
      ) : Nil
        msg_start = out_buf.pos
        hdr = uninitialized UInt8[7]
        hdr[0] = 'D'.ord.to_u8
        hdr[1] = 0_u8
        hdr[2] = 0_u8
        hdr[3] = 0_u8
        hdr[4] = 0_u8
        IO::ByteFormat::BigEndian.encode(encoders.size.to_i16, hdr.to_slice[5, 2])
        out_buf.write(hdr.to_slice)

        encoders.each do |enc|
          row = enc.is_const? ? 0 : phys_row
          col = enc.col
          if enc.has_nulls? && col.null?(row)
            out_buf.write(NULL_CELL_BYTES.to_slice)
            next
          end

          case enc.kind
          when .bool_text?
            b = col.unsafe_as(Arrow::BooleanArray).raw_value(row)
            out_buf.write((b ? BOOL_TRUE_BYTES : BOOL_FALSE_BYTES).to_slice)
          when .utf8_text?
            bytes = col.unsafe_as(Arrow::Utf8ViewArray).raw_bytes(row)
            write_be32(out_buf, bytes.size.to_i32)
            out_buf.write(bytes) unless bytes.empty?
          when .int64_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Arrow::Int64Array).values_ptr[row])
          when .int32_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Arrow::Int32Array).values_ptr[row].to_i64)
          when .int16_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Arrow::Int16Array).values_ptr[row].to_i64)
          when .int8_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Arrow::Int8Array).values_ptr[row].to_i64)
          when .uint64_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Arrow::UInt64Array).values_ptr[row])
          when .uint32_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Arrow::UInt32Array).values_ptr[row].to_u64)
          when .uint16_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Arrow::UInt16Array).values_ptr[row].to_u64)
          when .uint8_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Arrow::UInt8Array).values_ptr[row].to_u64)
          when .float64_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            format_float(col.unsafe_as(Arrow::Float64Array).values_ptr[row], out_buf)
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          when .float32_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            format_float(col.unsafe_as(Arrow::Float32Array).values_ptr[row], out_buf)
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          when .date32_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            days = col.unsafe_as(Arrow::Int32Array).values_ptr[row].to_i64
            Time.unix(days * 86_400_i64).to_s(out_buf, "%Y-%m-%d")
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          when .timestamp_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            arr = col.unsafe_as(Arrow::Int64Array)
            format_timestamp(arr.values_ptr[row], arr.data_type.time_unit, out_buf)
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          else
            write_column_cell_binary(out_buf, cell_buf, col, row)
          end
        end

        msg_len = (out_buf.pos - msg_start - 1).to_i32
        IO::ByteFormat::BigEndian.encode(msg_len, Slice.new(out_buf.buffer + msg_start + 1, 4))
      end

      # Batched zero-alloc encoder emitting up to `limit` logical rows from `batch`
      # into `io` in large ~56 KiB chunks via `out_buf`.
      def write_batch_data_rows(
        io : IO,
        batch : Arrow::RecordBatch,
        start_offset : Int32,
        limit : Int32,
        out_buf : IO::Memory,
        cell_buf : IO::Memory,
        result_formats : Array(Int16) | Array(::PgWire::FormatCode) | Nil = nil,
      ) : Int32
        encoders = build_col_encoders(batch.columns, result_formats)
        out_buf.clear
        emitted = 0

        if sel = batch.selection
          sel_ptr = sel.indices_ptr
          total = sel.length
          idx = start_offset
          while idx < total && emitted < limit
            write_encoded_row(out_buf, cell_buf, encoders, sel_ptr[idx].to_i32)
            idx += 1
            emitted += 1
            if out_buf.pos >= 56_000
              io.write(out_buf.to_slice)
              out_buf.clear
            end
          end
        else
          total = batch.physical_row_count
          r = start_offset
          while r < total && emitted < limit
            write_encoded_row(out_buf, cell_buf, encoders, r)
            r += 1
            emitted += 1
            if out_buf.pos >= 56_000
              io.write(out_buf.to_slice)
              out_buf.clear
            end
          end
        end

        if out_buf.pos > 0
          io.write(out_buf.to_slice)
          out_buf.clear
        end
        emitted
      end

      # Encodes a single physical row from a `RecordBatch` into a PostgreSQL
      # text- or binary-format `DataRow` (`'D'`) reusing `row_buf` and `cell_buf`.
      def write_data_row_batch(
        io : IO,
        batch : Arrow::RecordBatch,
        phys_row : Int32,
        row_buf : IO::Memory,
        cell_buf : IO::Memory,
        result_formats : Array(Int16) | Array(::PgWire::FormatCode) | Nil = nil,
      ) : Nil
        row_buf.clear
        cols = batch.columns
        row_buf.write_bytes(cols.size.to_i16, IO::ByteFormat::BigEndian)
        cols.each_with_index do |col, col_idx|
          if resolve_format_code(result_formats, col_idx) == 1_i16
            write_column_cell_binary(row_buf, cell_buf, col, phys_row)
          else
            write_column_cell(row_buf, cell_buf, col, phys_row)
          end
        end
        ::PgWire::Codec.write_message(io, 'D', row_buf.to_slice)
      end

      # Encodes cell `(col, row)` in PostgreSQL binary wire format into `row_buf`.
      private def write_column_cell_binary(
        row_buf : IO::Memory,
        cell_buf : IO::Memory,
        col : Arrow::ColumnArray,
        row : Int32,
      ) : Nil
        if col.null?(row)
          row_buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
          return
        end

        case col
        when Arrow::ConstantArray
          write_column_cell_binary(row_buf, cell_buf, col.value, 0)
        when Arrow::BooleanArray
          row_buf.write_bytes(1_i32, IO::ByteFormat::BigEndian)
          row_buf.write_byte(col.raw_value(row) ? 1_u8 : 0_u8)
        when Arrow::Utf8ViewArray
          bytes = col.raw_bytes(row)
          row_buf.write_bytes(bytes.size.to_i32, IO::ByteFormat::BigEndian)
          row_buf.write(bytes)
        when Arrow::Int8Array
          row_buf.write_bytes(2_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i16, IO::ByteFormat::BigEndian)
        when Arrow::Int16Array
          row_buf.write_bytes(2_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row), IO::ByteFormat::BigEndian)
        when Arrow::UInt8Array
          row_buf.write_bytes(2_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i16, IO::ByteFormat::BigEndian)
        when Arrow::Int32Array
          row_buf.write_bytes(4_i32, IO::ByteFormat::BigEndian)
          if col.data_type.kind.date32?
            row_buf.write_bytes(col.raw_value(row) - PG_EPOCH_UNIX_DAYS, IO::ByteFormat::BigEndian)
          else
            row_buf.write_bytes(col.raw_value(row), IO::ByteFormat::BigEndian)
          end
        when Arrow::UInt16Array
          row_buf.write_bytes(4_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i32, IO::ByteFormat::BigEndian)
        when Arrow::Int64Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          if col.data_type.kind.timestamp?
            raw = col.raw_value(row)
            unix_us = case col.data_type.time_unit
                      when Arrow::TimeUnit::Second      then raw * 1_000_000_i64
                      when Arrow::TimeUnit::Millisecond then raw * 1_000_i64
                      when Arrow::TimeUnit::Microsecond then raw
                      else                                   raw // 1_000_i64
                      end
            row_buf.write_bytes(unix_us - PG_EPOCH_UNIX_MICROS, IO::ByteFormat::BigEndian)
          else
            row_buf.write_bytes(col.raw_value(row), IO::ByteFormat::BigEndian)
          end
        when Arrow::UInt32Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i64, IO::ByteFormat::BigEndian)
        when Arrow::UInt64Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i64!, IO::ByteFormat::BigEndian)
        when Arrow::Float32Array
          row_buf.write_bytes(4_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).unsafe_as(UInt32), IO::ByteFormat::BigEndian)
        when Arrow::Float64Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).unsafe_as(UInt64), IO::ByteFormat::BigEndian)
        else
          write_column_cell(row_buf, cell_buf, col, row)
        end
      end

      # Encodes cell `(col, row)` in PostgreSQL text wire format into `row_buf` using scratch `cell_buf`.
      private def write_column_cell(
        row_buf : IO::Memory,
        cell_buf : IO::Memory,
        col : Arrow::ColumnArray,
        row : Int32,
      ) : Nil
        if col.null?(row)
          row_buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
          return
        end

        case col
        when Arrow::ConstantArray
          write_column_cell(row_buf, cell_buf, col.value, 0)
        when Arrow::BooleanArray
          row_buf.write_bytes(1_i32, IO::ByteFormat::BigEndian)
          row_buf.write_byte((col.raw_value(row) ? 't' : 'f').ord.to_u8)
        when Arrow::Utf8ViewArray
          bytes = col.raw_bytes(row)
          row_buf.write_bytes(bytes.size.to_i32, IO::ByteFormat::BigEndian)
          row_buf.write(bytes)
        when Arrow::Int8Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::Int16Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::Int32Array
          cell_buf.clear
          if col.data_type.kind.date32?
            days = col.raw_value(row).to_i64
            Time.unix(days * 86_400_i64).to_s(cell_buf, "%Y-%m-%d")
          else
            cell_buf << col.raw_value(row)
          end
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::Int64Array
          cell_buf.clear
          if col.data_type.kind.timestamp?
            format_timestamp(col.raw_value(row), col.data_type.time_unit, cell_buf)
          else
            cell_buf << col.raw_value(row)
          end
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::UInt8Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::UInt16Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::UInt32Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::UInt64Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::Float32Array
          cell_buf.clear
          format_float(col.raw_value(row), cell_buf)
          emit_cell_buf(row_buf, cell_buf)
        when Arrow::Float64Array
          cell_buf.clear
          format_float(col.raw_value(row), cell_buf)
          emit_cell_buf(row_buf, cell_buf)
        else
          raise UnsupportedError.new("PG wire text encoding does not support #{col.class}")
        end
      end

      # Writes the length-prefixed contents of `cell_buf` into `row_buf`.
      @[AlwaysInline]
      private def emit_cell_buf(row_buf : IO::Memory, cell_buf : IO::Memory) : Nil
        slice = cell_buf.to_slice
        row_buf.write_bytes(slice.size.to_i32, IO::ByteFormat::BigEndian)
        row_buf.write(slice)
      end

      # Formats a `Float32` or `Float64` using PostgreSQL text conventions (`NaN`, `Infinity`, `-Infinity`).
      private def format_float(v : Float32 | Float64, io : IO) : Nil
        if v.nan?
          io << "NaN"
        elsif v.infinite?
          io << (v > 0 ? "Infinity" : "-Infinity")
        else
          io << v
        end
      end

      # Formats an Arrow timestamp integer `raw` with `unit` in PostgreSQL text format (`YYYY-MM-DD HH:MM:SS[.ffffff]`).
      private def format_timestamp(raw : Int64, unit : Arrow::TimeUnit?, io : IO) : Nil
        t = case unit
            when Arrow::TimeUnit::Second
              Time.unix(raw)
            when Arrow::TimeUnit::Millisecond
              secs = raw // 1_000_i64
              rem_ms = raw % 1_000_i64
              Time.unix(secs) + Time::Span.new(nanoseconds: (rem_ms * 1_000_000_i64).to_i32)
            when Arrow::TimeUnit::Microsecond
              secs = raw // 1_000_000_i64
              rem_us = raw % 1_000_000_i64
              Time.unix(secs) + Time::Span.new(nanoseconds: (rem_us * 1_000_i64).to_i32)
            else # Nanosecond
              secs = raw // 1_000_000_000_i64
              rem_ns = raw % 1_000_000_000_i64
              Time.unix(secs) + Time::Span.new(nanoseconds: rem_ns.to_i32)
            end
        if t.nanosecond == 0
          t.to_s(io, "%Y-%m-%d %H:%M:%S")
        else
          t.to_s(io, "%Y-%m-%d %H:%M:%S.%6N")
        end
      end
    end

    # Lexical SQL helpers for `$1`, `$2`, ... parameter substitution.
    #
    # ```
    # sql = QueryFlow::PG::SqlParams.substitute(
    #   "SELECT * FROM users WHERE id = $1 AND name = $2",
    #   ["42", "Alice"],
    #   [QueryFlow::PG::OID_INT8, QueryFlow::PG::OID_TEXT],
    # )
    # sql # => "SELECT * FROM users WHERE id = 42 AND name = 'Alice'"
    # ```
    module SqlParams
      extend self

      # :nodoc:
      INT_REGEX = /\A[+-]?\d+\z/
      # :nodoc:
      FLOAT_REGEX = /\A[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?\z|\A[+-]?\d+[eE][+-]?\d+\z/

      # Splits a semicolon-separated SQL string into individual non-empty statements,
      # ignoring semicolons inside quotes and SQL comments.
      def split_statements(sql : String) : Array(String)
        ::PgWire::SqlUtils.split_statements(sql)
      end

      # Returns the highest `$N` parameter placeholder index referenced in `sql`
      # (or `0` if none appear outside literals and comments).
      def max_param_index(sql : String) : Int32
        ::PgWire::SqlUtils.max_param_index(sql)
      end

      # Substitutes `$1`, `$2`, ... placeholders with properly escaped/typed SQL literals.
      def substitute(
        sql : String,
        values : Array(String?),
        param_oids : Array(Int32),
        force_strings_for_unknown : Bool = false,
      ) : String
        out = String::Builder.new(sql.bytesize + 32)
        i = 0
        len = sql.bytesize

        while i < len
          ch = sql.byte_at(i).chr
          if ch == '\''
            j = skip_quoted(sql, i, '\'')
            out << sql.byte_slice(i, j - i)
            i = j
          elsif ch == '"'
            j = skip_quoted(sql, i, '"')
            out << sql.byte_slice(i, j - i)
            i = j
          elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
            j = skip_line_comment(sql, i)
            out << sql.byte_slice(i, j - i)
            i = j
          elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
            j = skip_block_comment(sql, i)
            out << sql.byte_slice(i, j - i)
            i = j
          elsif ch == '$' && i + 1 < len && sql.byte_at(i + 1).chr.ascii_number?
            j = i + 1
            while j < len && sql.byte_at(j).chr.ascii_number?
              j += 1
            end
            idx = sql.byte_slice(i + 1, j - (i + 1)).to_i32
            if idx < 1 || idx > values.size
              raise Error.new("Missing bound parameter $#{idx} (received #{values.size} parameters)")
            end
            oid = idx <= param_oids.size ? param_oids[idx - 1] : OID_UNKNOWN
            out << format_literal(values[idx - 1], oid, force_strings_for_unknown)
            i = j
          else
            out << ch
            i += 1
          end
        end

        out.to_s
      end

      # Builds a probe SQL string for `Parse` / `Describe('S')` by replacing `$N`
      # placeholders with typed dummy literals (`NULL` when type is unknown, or
      # `1` immediately after `LIMIT`/`OFFSET`).
      def substitute_probe(sql : String, param_oids : Array(Int32)) : String
        out = String::Builder.new(sql.bytesize + 16)
        i = 0
        len = sql.bytesize
        last_word = ""

        while i < len
          ch = sql.byte_at(i).chr
          if ch == '\''
            j = skip_quoted(sql, i, '\'')
            out << sql.byte_slice(i, j - i)
            last_word = ""
            i = j
          elsif ch == '"'
            j = skip_quoted(sql, i, '"')
            out << sql.byte_slice(i, j - i)
            last_word = ""
            i = j
          elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
            j = skip_line_comment(sql, i)
            out << sql.byte_slice(i, j - i)
            i = j
          elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
            j = skip_block_comment(sql, i)
            out << sql.byte_slice(i, j - i)
            i = j
          elsif ch.ascii_letter? || ch == '_'
            j = i + 1
            while j < len && (sql.byte_at(j).chr.ascii_alphanumeric? || sql.byte_at(j) == '_'.ord)
              j += 1
            end
            word = sql.byte_slice(i, j - i)
            last_word = word.upcase
            out << word
            i = j
          elsif ch == '$' && i + 1 < len && sql.byte_at(i + 1).chr.ascii_number?
            j = i + 1
            while j < len && sql.byte_at(j).chr.ascii_number?
              j += 1
            end
            idx = sql.byte_slice(i + 1, j - (i + 1)).to_i32
            oid = idx >= 1 && idx <= param_oids.size ? param_oids[idx - 1] : OID_UNKNOWN
            if last_word == "LIMIT" || last_word == "OFFSET"
              out << '1'
            else
              out << probe_literal_for_oid(oid)
            end
            last_word = ""
            i = j
          else
            last_word = "" unless ch.ascii_whitespace?
            out << ch
            i += 1
          end
        end

        out.to_s
      end

      # Formats a bound parameter `value` into a safely escaped SQL literal
      # guided by PostgreSQL type `oid` (or inferred when `OID_UNKNOWN`).
      def format_literal(
        value : String?,
        oid : Int32 = OID_UNKNOWN,
        force_string_for_unknown : Bool = false,
      ) : String
        return "NULL" if value.nil?

        case oid
        when OID_BOOL
          low = value.strip.downcase
          if low == "t" || low == "true" || low == "1" || low == "yes" || low == "on"
            "TRUE"
          elsif low == "f" || low == "false" || low == "0" || low == "no" || low == "off"
            "FALSE"
          else
            raise Error.new("Invalid boolean parameter value: #{value.inspect}")
          end
        when OID_INT2, OID_INT4, OID_INT8
          trimmed = value.strip
          parsed = trimmed.to_i64? || raise Error.new("Invalid integer parameter value: #{value.inspect}")
          parsed.to_s
        when OID_FLOAT4, OID_FLOAT8
          trimmed = value.strip
          parsed = trimmed.to_f64? || raise Error.new("Invalid float parameter value: #{value.inspect}")
          parsed.to_s
        when OID_NUMERIC
          trimmed = value.strip
          if (INT_REGEX.matches?(trimmed) && trimmed.to_i64?) || (FLOAT_REGEX.matches?(trimmed) && trimmed.to_f64?)
            trimmed
          else
            quote_string(value)
          end
        when OID_TEXT, OID_BYTEA, OID_DATE, OID_TIMESTAMP, OID_TIMESTAMPTZ
          quote_string(value)
        else
          return quote_string(value) if force_string_for_unknown

          trimmed = value.strip
          low = trimmed.downcase
          if low == "true"
            "TRUE"
          elsif low == "false"
            "FALSE"
          elsif INT_REGEX.matches?(trimmed) && trimmed.to_i64?
            trimmed
          elsif FLOAT_REGEX.matches?(trimmed) && trimmed.to_f64?
            trimmed
          else
            quote_string(value)
          end
        end
      end

      # Wraps `value` in single-quoted SQL string literal syntax, escaping
      # embedded single quotes and stripping NUL bytes.
      def quote_string(value : String) : String
        String.build(value.bytesize + 2) do |io|
          io << '\''
          value.each_char do |ch|
            io << '\'' if ch == '\''
            io << ch unless ch == '\0'
          end
          io << '\''
        end
      end

      # Returns a typed dummy SQL literal for PostgreSQL type `oid` used during `Parse` schema probing.
      private def probe_literal_for_oid(oid : Int32) : String
        case oid
        when OID_BOOL                     then "FALSE"
        when OID_INT2, OID_INT4, OID_INT8 then "0"
        when OID_FLOAT4, OID_FLOAT8       then "0.0"
        when OID_TEXT                     then "''"
        else                                   "NULL"
        end
      end

      # Advances past a single- or double-quoted SQL literal starting at `start`, handling doubled quote escapes.
      private def skip_quoted(sql : String, start : Int32, quote : Char) : Int32
        len = sql.bytesize
        i = start + 1
        q_ord = quote.ord
        while i < len
          if sql.byte_at(i) == q_ord
            if i + 1 < len && sql.byte_at(i + 1) == q_ord
              i += 2
            else
              return i + 1
            end
          else
            i += 1
          end
        end
        len
      end

      # Advances past a `-- ...` SQL line comment starting at `start`.
      private def skip_line_comment(sql : String, start : Int32) : Int32
        len = sql.bytesize
        i = start + 2
        while i < len && sql.byte_at(i) != '\n'.ord
          i += 1
        end
        i < len ? i + 1 : len
      end

      # Advances past a `/* ... */` SQL block comment starting at `start`.
      private def skip_block_comment(sql : String, start : Int32) : Int32
        len = sql.bytesize
        i = start + 2
        while i + 1 < len
          if sql.byte_at(i) == '*'.ord && sql.byte_at(i + 1) == '/'.ord
            return i + 2
          end
          i += 1
        end
        len
      end
    end

    # Result of a `psql` / driver meta-command (such as `SET`, `SHOW`, `SELECT version()`).
    struct MetaResult
      # Output column descriptions (`empty` for commands that do not return rows).
      getter fields : Array(FieldDescription)
      # Text-encoded result rows matching `#fields`.
      getter rows : Array(Array(String?))
      # PostgreSQL `CommandComplete` tag (e.g. `"SET"`, `"SHOW"`, `"SELECT 1"`).
      getter command_tag : String

      # Creates a `MetaResult` with `fields`, `rows`, and `command_tag`.
      def initialize(
        @fields : Array(FieldDescription),
        @rows : Array(Array(String?)),
        @command_tag : String,
      )
      end

      # Returns `true` when this meta-command produces a result set (`!fields.empty?`).
      def returns_rows? : Bool
        !@fields.empty?
      end
    end

    # Multi-fiber PostgreSQL Wire Protocol v3.0 TCP/TLS server backed by a `QueryFlow::Session`
    # and powered by `::PgWire::Server`.
    #
    # Automatically registers `PgCatalog` (`pg_catalog` and `information_schema`) on
    # `session`, and supports Simple Query, Extended Query (`Parse`/`Bind`/`Describe`/`Execute`/`Sync`),
    # TLS negotiation (including hot-reloadable TLS via `ReloadableTlsContext`),
    # multi-tenant `SessionProvider` / `QueryExecutor` hooks, and `queryflow-metrics`
    # `AuthProvider`, `QuotaEnforcer`, and `UsageMeter`.
    #
    # ```
    # session = QueryFlow::Session.new
    # server = QueryFlow::PG::Server.new(session, host: "127.0.0.1", port: 0)
    # server.start
    # puts "Listening on port #{server.port}"
    # server.stop
    # ```
    class Server
      # Callback resolving a per-tenant `QueryFlow::Session` for each client connection.
      alias SessionProvider = Proc(QueryFlow::Security::TenantContext?, QueryFlow::Session)
      # Callback executing a SQL query string with tenant context and cancellation token,
      # returning a streaming `QueryFlow::RecordBatchStream`.
      alias QueryExecutor = Proc(String, QueryFlow::Security::TenantContext?, QueryFlow::CancellationToken, QueryFlow::RecordBatchStream)

      # Default `QueryFlow::Session` backing connections when `#session_provider` is not set.
      getter session : Session
      # Server version string advertised to PostgreSQL clients in startup parameters and `version()`.
      getter server_version : String
      # Returns `true` if cleartext TCP connections are rejected unless upgraded via SSL.
      getter? require_ssl : Bool
      # Optional `QueryFlow::Security::AuthProvider` used to authenticate client credentials.
      getter auth_provider : Security::AuthProvider?
      # Optional `QueryFlow::Security::QuotaEnforcer` enforcing concurrency, scan, and memory budgets.
      getter quota_enforcer : Security::QuotaEnforcer?
      # Optional `QueryFlow::Security::UsageMeter` recording per-tenant query bytes.
      getter usage_meter : Security::UsageMeter?
      # Optional server-enforced maximum statement timeout.
      getter query_timeout : Time::Span?
      # Optional multi-tenant session resolver invoked on connection startup.
      getter session_provider : SessionProvider?
      # Optional custom SQL query executor bypassing direct local session execution.
      getter query_executor : QueryExecutor?
      # Underlying `::PgWire::Server` instance managing sockets, TLS, and wire framing.
      getter pgwire_server : ::PgWire::Server

      @tenant_mutex = Sync::Mutex.new
      @pending_tenants = {} of Fiber => Security::TenantContext

      # Creates a new PostgreSQL wire server backed by `session` on `host:port`,
      # registering `PgCatalog` and configuring authentication, TLS, timeouts,
      # and optional multi-tenant/security hooks.
      def initialize(
        @session : Session,
        host : String = "127.0.0.1",
        port : Int32 = 0,
        password : String? = nil,
        password_validator : Proc(String, String, Bool)? = nil,
        exec_ctx : Fiber::ExecutionContext = Fiber::ExecutionContext.default,
        @server_version : String = "16.0 (QueryFlow #{QueryFlow::VERSION})",
        ssl_context : OpenSSL::SSL::Context::Server? = nil,
        @require_ssl : Bool = false,
        @auth_provider : Security::AuthProvider? = nil,
        @quota_enforcer : Security::QuotaEnforcer? = nil,
        @usage_meter : Security::UsageMeter? = nil,
        @query_timeout : Time::Span? = nil,
        @session_provider : SessionProvider? = nil,
        @query_executor : QueryExecutor? = nil,
        authenticator : ::PgWire::Authenticator? = nil,
        ssl_context_provider : ::PgWire::Server::SslContextProvider? = nil,
        reloadable_tls : Security::ReloadableTlsContext? = nil,
        max_connections : Int32? = nil,
        read_timeout : Time::Span? = nil,
        write_timeout : Time::Span? = nil,
      )
        PgCatalog.register(@session)
        @pgwire_server = uninitialized ::PgWire::Server

        resolved_auth = authenticator || build_authenticator(password, password_validator)
        resolved_ssl_provider = ssl_context_provider || (reloadable_tls ? -> : OpenSSL::SSL::Context::Server? { reloadable_tls.current } : nil)

        extra_params = {
          "search_path"          => "\"$user\", public",
          "queryflow.tenant_id"  => "default",
          "queryflow.project_id" => "default",
        }
        if to = @query_timeout
          extra_params["statement_timeout"] = to.total_milliseconds.to_i64.to_s
        end

        @pgwire_server = ::PgWire::Server.new(
          handler_factory: -> : ::PgWire::Handler { SessionHandler.new(self) },
          host: host,
          port: port,
          authenticator: resolved_auth,
          ssl_context: ssl_context,
          ssl_context_provider: resolved_ssl_provider,
          require_tls: @require_ssl,
          max_connections: max_connections,
          read_timeout: read_timeout,
          write_timeout: write_timeout,
          server_version: @server_version,
          default_params: extra_params,
          exec_ctx: exec_ctx,
        )
      end

      # Returns the bound listen address (e.g. `"127.0.0.1"`).
      def host : String
        @pgwire_server.host
      end

      # Returns the bound TCP port (resolving the ephemeral port when initialized with `port: 0`).
      def port : Int32
        @pgwire_server.port
      end

      # Returns the currently configured server TLS context, if any.
      def ssl_context : OpenSSL::SSL::Context::Server?
        @pgwire_server.ssl_context
      end

      # Hot-swaps the active TLS server context for all newly negotiated SSL
      # PostgreSQL connections without restarting the listener.
      def ssl_context=(ctx : OpenSSL::SSL::Context::Server?) : OpenSSL::SSL::Context::Server?
        @pgwire_server.ssl_context = ctx
      end

      # Returns `true` while the server accept loop is active.
      def running? : Bool
        @pgwire_server.running?
      end

      # Returns the number of currently active client connections.
      def active_connections_count : Int32
        @pgwire_server.active_connections_count
      end

      # Binds the listener socket and starts accepting PostgreSQL client connections.
      def start : Nil
        @pgwire_server.start
      end

      # Stops accepting new connections and closes the server listener.
      def stop : Nil
        @pgwire_server.stop
      end

      # Gracefully shuts down the server, draining active connections.
      def shutdown : Nil
        @pgwire_server.shutdown
      end

      # Resolves the `QueryFlow::Session` for `tenant_ctx` and ensures `PgCatalog` is registered on it.
      protected def session_for(tenant_ctx : Security::TenantContext?) : Session
        sess = if provider = @session_provider
                 provider.call(tenant_ctx)
               else
                 @session
               end
        PgCatalog.register(sess)
        sess
      end

      # Temporarily associates an authenticated `TenantContext` with the current connection fiber.
      protected def store_tenant_context(tctx : Security::TenantContext) : Nil
        @tenant_mutex.synchronize { @pending_tenants[Fiber.current] = tctx }
      end

      # Retrieves and removes the authenticated `TenantContext` stashed for the current connection fiber.
      protected def take_tenant_context : Security::TenantContext?
        @tenant_mutex.synchronize { @pending_tenants.delete(Fiber.current) }
      end

      # Builds the `::PgWire::Authenticator` from `@auth_provider`, `password_validator`, `password`, or trust mode.
      private def build_authenticator(
        password : String?,
        password_validator : Proc(String, String, Bool)?,
      ) : ::PgWire::Authenticator
        if provider = @auth_provider
          ::PgWire::CleartextAuthenticator.new do |auth_ctx, supplied|
            requested_tenant = auth_ctx.startup_params["tenant_id"]?.presence
            begin
              tctx = provider.authenticate_password(
                auth_ctx.user,
                supplied,
                required_role: Security::Role::Query,
                requested_tenant: requested_tenant,
              )
              store_tenant_context(tctx)
              ::PgWire::AuthResult.ok(
                principal: tctx.principal.presence || auth_ctx.user,
                extra_params: {
                  "queryflow.tenant_id"  => tctx.tenant_id,
                  "queryflow.project_id" => tctx.project_id,
                },
              )
            rescue ex : Security::AuthenticationError
              ::PgWire::AuthResult.fail(
                ex.message || "password authentication failed for user \"#{auth_ctx.user}\"",
                "28P01",
              )
            rescue ex : Security::AuthorizationError
              ::PgWire::AuthResult.fail(
                ex.message || "permission denied for user \"#{auth_ctx.user}\"",
                "42501",
              )
            end
          end
        elsif validator = password_validator
          ::PgWire::CleartextAuthenticator.new do |auth_ctx, supplied|
            validator.call(auth_ctx.user, supplied)
          end
        elsif pwd = password
          ::PgWire::CleartextAuthenticator.new(pwd)
        else
          ::PgWire::TrustAuthenticator.new
        end
      end

      # Prepared statement metadata stored in `::PgWire::ConnectionContext#statements`.
      private class QueryFlowStatement < ::PgWire::PreparedStatement
        # Cached `MetaResult` when this prepared statement is a driver/session meta-command.
        getter meta_result : MetaResult?
        # Output `Arrow::Schema` inferred during `Parse` for SQL queries.
        getter schema : Arrow::Schema?

        # Creates a prepared statement record holding either a `meta_result` or inferred `schema`.
        def initialize(
          name : String,
          query : String,
          param_oids : Array(Int32),
          @meta_result : MetaResult? = nil,
          @schema : Arrow::Schema? = nil,
          empty_query : Bool = false,
        )
          super(name, query, param_oids, nil, empty_query: empty_query)
        end
      end

      # Bound portal state holding either a `MetaResult` or a lazily-executed
      # `LogicalPlan` and optional open `RecordBatchStream` for paginated execution.
      private class PortalState
        # SQL query text after parameter substitution.
        getter bound_query : String
        # Cached `MetaResult` when this portal executes a meta-command.
        getter meta_result : MetaResult?
        # Compiled `LogicalPlan` when this portal executes a SQL query.
        getter plan : LogicalPlan?
        # Returns `true` if the bound statement was empty.
        getter? empty_query : Bool

        # Active `RecordBatchStream` retained across suspended `Execute` calls.
        property stream : RecordBatchStream?
        # Active `TaskContext` associated with `#stream` for budget enforcement and metering.
        property task_context : TaskContext?
        # Cumulative estimated scanned bytes observed across batches in this portal.
        property scanned_bytes : Int64 = 0_i64
        # Partially consumed `Arrow::RecordBatch` held across paginated `Execute` calls.
        property current_batch : Arrow::RecordBatch?
        # Logical row offset into `#current_batch` for the next paginated `Execute`.
        property current_row_offset : Int32 = 0
        # Row offset into `#meta_result` rows for paginated meta-command `Execute`.
        property meta_row_offset : Int32 = 0
        # Marks whether all rows in this portal have been emitted.
        property exhausted : Bool = false

        # Creates a `PortalState` for `bound_query` with either a `meta_result`, `plan`, or `empty_query` flag.
        def initialize(
          @bound_query : String,
          @meta_result : MetaResult? = nil,
          @plan : LogicalPlan? = nil,
          @empty_query : Bool = false,
        )
        end

        # Returns the output `Arrow::Schema` of `#plan`, if present.
        def schema : Arrow::Schema?
          @plan.try(&.schema)
        end

        # Releases any buffered `Arrow::RecordBatch` and closes any open `RecordBatchStream`.
        def release : Nil
          if b = @current_batch
            @current_batch = nil
            b.release
          end
          if s = @stream
            @stream = nil
            s.close
          end
          @current_row_offset = 0
        end
      end

      # Per-connection `::PgWire::Handler` bridging `::PgWire::Server` to `QueryFlow::Session`.
      private class SessionHandler < ::PgWire::Handler
        @server : Server
        @tenant_context : Security::TenantContext? = nil
        @resolved_session : Session? = nil
        @database : String
        @statement_timeout : Time::Span?
        @portal_states = {} of String => PortalState
        @cancel_mutex = Sync::Mutex.new
        @active_cancel : CancellationToken? = nil
        @cell_buf = IO::Memory.new(64)
        @out_buf = IO::Memory.new(65_536)

        # Creates a per-connection `SessionHandler` attached to `server`.
        def initialize(@server : Server)
          @database = @server.session.default_catalog_name
          @statement_timeout = @server.query_timeout
        end

        # Returns the authenticated tenant ID for this connection, or `"default"`.
        def tenant_id : String
          @tenant_context.try(&.tenant_id) || "default"
        end

        # Returns the lazily resolved `QueryFlow::Session` for this connection's tenant.
        private def active_session : Session
          @resolved_session ||= @server.session_for(@tenant_context)
        end

        # Captures the authenticated tenant context, database name, and session on connection startup.
        def on_startup(ctx : ::PgWire::ConnectionContext) : Nil
          @tenant_context = @server.take_tenant_context
          @database = ctx.startup_params["database"]?.presence || @server.session.default_catalog_name
          @resolved_session = @server.session_for(@tenant_context)
        end

        # Handles a PostgreSQL Simple Query (`'Q'`) message, splitting and executing each statement.
        def on_simple_query(ctx : ::PgWire::ConnectionContext, sql : String, writer : ::PgWire::RowWriter) : Nil
          stmts = ::PgWire::SqlUtils.split_statements(sql)
          if stmts.empty?
            writer.write_empty_query
            return
          end

          stmts.each do |stmt_sql|
            with_pg_errors do
              if meta = try_handle_meta_query(ctx, stmt_sql)
                write_meta_result(writer.io, meta, send_row_desc: true)
              elsif PgCatalog.catalog_query?(stmt_sql)
                if @server.quota_enforcer.nil? && @server.usage_meter.nil? &&
                   (fast_meta = PgCatalog.try_fast_catalog_query(stmt_sql, active_session))
                  write_meta_result(writer.io, fast_meta, send_row_desc: true)
                else
                  norm_sql = PgCatalog.normalize_pg_sql(stmt_sql)
                  plan = active_session.sql(norm_sql).build
                  rows_sent = stream_plan_to_io(ctx, writer.io, plan, send_row_desc: true)
                  writer.write_command_complete("SELECT #{rows_sent}")
                end
              elsif executor = @server.query_executor
                rows_sent = stream_executor_to_io(ctx, writer.io, executor, stmt_sql)
                writer.write_command_complete("SELECT #{rows_sent}")
              else
                plan = active_session.sql(stmt_sql).build
                rows_sent = stream_plan_to_io(ctx, writer.io, plan, send_row_desc: true)
                writer.write_command_complete("SELECT #{rows_sent}")
              end
            end
          end
        end

        # Handles an Extended Query `Parse` (`'P'`) message, validating SQL and inferring its output schema.
        def on_parse(
          ctx : ::PgWire::ConnectionContext,
          stmt_name : String,
          query : String,
          param_oids : Array(Int32),
        ) : ::PgWire::PreparedStatement
          with_pg_errors do
            trimmed = query.strip.rstrip(';').strip
            if trimmed.empty?
              return QueryFlowStatement.new(stmt_name, "", param_oids, empty_query: true)
            end

            max_idx = ::PgWire::SqlUtils.max_param_index(trimmed)
            param_count = Math.max(param_oids.size, max_idx)
            raw_oids = Array(Int32).new(param_count) { |i| i < param_oids.size ? param_oids[i] : OID_UNKNOWN }

            if param_count == 0 && (meta = try_handle_meta_query(ctx, trimmed, mutate: false))
              return QueryFlowStatement.new(stmt_name, trimmed, raw_oids, meta_result: meta)
            end

            probe_sql = param_count > 0 ? SqlParams.substitute_probe(trimmed, raw_oids) : trimmed
            if meta = try_handle_meta_query(ctx, probe_sql, mutate: false)
              QueryFlowStatement.new(stmt_name, trimmed, raw_oids, meta_result: meta)
            else
              eff_probe = PgCatalog.catalog_query?(probe_sql) ? PgCatalog.normalize_pg_sql(probe_sql) : probe_sql
              probe_plan = active_session.sql(eff_probe).build
              QueryFlowStatement.new(stmt_name, trimmed, raw_oids, schema: probe_plan.schema)
            end
          end
        end

        # Handles `Describe` (`'D'`) for a prepared statement (`'S'`), returning parameter OIDs and field descriptions.
        def on_describe_statement(
          ctx : ::PgWire::ConnectionContext,
          stmt : ::PgWire::PreparedStatement,
        ) : {Array(Int32), Array(FieldDescription)?}
          described_oids = stmt.param_oids.map { |o| o == OID_UNKNOWN ? OID_TEXT : o }
          return {described_oids, nil} if stmt.empty_query?

          if qstmt = stmt.as?(QueryFlowStatement)
            if meta = qstmt.meta_result
              return {described_oids, meta.returns_rows? ? meta.fields : nil}
            elsif schema = qstmt.schema
              return {described_oids, FieldDescription.from_schema(schema)}
            end
          end

          {described_oids, stmt.fields}
        end

        # Handles an Extended Query `Bind` (`'B'`) message, substituting parameters and planning the portal.
        def on_bind(
          ctx : ::PgWire::ConnectionContext,
          portal : ::PgWire::Portal,
          stmt : ::PgWire::PreparedStatement,
        ) : Nil
          with_pg_errors do
            @portal_states.delete(portal.name).try(&.release)

            if stmt.empty_query?
              @portal_states[portal.name] = PortalState.new("", empty_query: true)
              return
            end

            param_values = portal.params_as_strings
            bound_sql = if stmt.param_oids.empty? && param_values.empty?
                          stmt.query
                        else
                          SqlParams.substitute(stmt.query, param_values, stmt.param_oids)
                        end

            if meta = try_handle_meta_query(ctx, bound_sql, mutate: false)
              @portal_states[portal.name] = PortalState.new(bound_sql, meta_result: meta)
              return
            end

            plan = begin
              eff_bound = PgCatalog.catalog_query?(bound_sql) ? PgCatalog.normalize_pg_sql(bound_sql) : bound_sql
              active_session.sql(eff_bound).build
            rescue ex : TypeError
              if !param_values.empty? && stmt.param_oids.any? { |o| o == OID_UNKNOWN }
                fallback_sql = SqlParams.substitute(
                  stmt.query, param_values, stmt.param_oids, force_strings_for_unknown: true
                )
                bound_sql = fallback_sql
                active_session.sql(fallback_sql).build
              else
                raise ex
              end
            end

            @portal_states[portal.name] = PortalState.new(bound_sql, plan: plan)
          end
        end

        # Handles `Describe` (`'D'`) for a bound portal (`'P'`), returning format-adjusted field descriptions.
        def on_describe_portal(
          ctx : ::PgWire::ConnectionContext,
          portal : ::PgWire::Portal,
        ) : Array(FieldDescription)?
          return nil if portal.empty_query?
          state = @portal_states[portal.name]?
          return nil unless state && !state.empty_query?

          if meta = state.meta_result
            return nil unless meta.returns_rows?
            meta.fields.map_with_index { |f, idx| f.with_format(portal.format_for_column(idx)) }
          elsif schema = state.schema
            FieldDescription.from_schema(schema, portal.result_formats)
          else
            nil
          end
        end

        # Handles an Extended Query `Execute` (`'E'`) message, streaming up to `max_rows` (or all rows if `0`).
        def on_execute(
          ctx : ::PgWire::ConnectionContext,
          portal : ::PgWire::Portal,
          max_rows : Int32,
          writer : ::PgWire::RowWriter,
        ) : Nil
          with_pg_errors do
            state = @portal_states[portal.name]? ||
                    raise ::PgWire::QueryError.new("ERROR", "34000", "Portal #{portal.name.inspect} does not exist")

            if state.empty_query?
              writer.write_empty_query
              return
            end

            if state.meta_result
              meta = try_handle_meta_query(ctx, state.bound_query, mutate: true) || state.meta_result.not_nil!
              execute_meta_portal(state, meta, max_rows, writer)
              return
            end

            plan = state.plan || raise Error.new("Portal #{portal.name.inspect} has no executable plan")
            execute_plan_portal(ctx, portal, state, plan, max_rows, writer)
          end
        end

        # Handles `Close` (`'C'`) for statements (`'S'`) or portals (`'P'`), releasing portal resources.
        def on_close(ctx : ::PgWire::ConnectionContext, target_type : Char, name : String) : Nil
          if target_type == 'P'
            @portal_states.delete(name).try(&.release)
          end
        end

        # Cancels the currently executing query's `CancellationToken` on an out-of-band `CancelRequest`.
        def on_cancel(ctx : ::PgWire::ConnectionContext) : Nil
          token = @cancel_mutex.synchronize { @active_cancel }
          token.try(&.cancel)
        end

        # Releases all open portal batches and streams when the client disconnects.
        def on_disconnect(ctx : ::PgWire::ConnectionContext) : Nil
          release_all_portals
        end

        # Streams rows from a `MetaResult` portal, honoring `max_rows` pagination.
        private def execute_meta_portal(
          state : PortalState,
          meta : MetaResult,
          max_rows : Int32,
          writer : ::PgWire::RowWriter,
        ) : Nil
          unless meta.returns_rows?
            state.exhausted = true
            writer.write_command_complete(meta.command_tag)
            return
          end

          sent = 0_i64
          total = meta.rows.size
          while state.meta_row_offset < total
            break if max_rows > 0 && sent >= max_rows
            writer.write_row_strings(meta.rows[state.meta_row_offset])
            state.meta_row_offset += 1
            sent += 1
          end

          if state.meta_row_offset < total
            writer.write_portal_suspended
          else
            state.exhausted = true
            tag = meta.command_tag.starts_with?("SELECT") ? "SELECT #{sent}" : meta.command_tag
            writer.write_command_complete(tag)
          end
        end

        # Executes a SQL `LogicalPlan` portal, supporting both full streaming and `max_rows` portal suspension.
        private def execute_plan_portal(
          ctx : ::PgWire::ConnectionContext,
          portal : ::PgWire::Portal,
          state : PortalState,
          plan : LogicalPlan,
          max_rows : Int32,
          writer : ::PgWire::RowWriter,
        ) : Nil
          if state.exhausted
            writer.write_command_complete("SELECT 0")
            return
          end

          permit = @server.quota_enforcer.try(&.acquire_query_slot!(tenant_id))
          cancel = register_active_cancel(ctx)
          begin
            if max_rows <= 0
              rows_sent = 0_i64
              if batch = state.current_batch
                state.current_batch = nil
                begin
                  rows_sent += emit_batch_rows(writer.io, batch, state.current_row_offset, Int32::MAX, portal.result_formats)
                ensure
                  batch.release
                end
                state.current_row_offset = 0
              end

              stream = state.stream
              unless stream
                if (executor = @server.query_executor) && !PgCatalog.catalog_query?(state.bound_query)
                  stream = executor.call(state.bound_query, @tenant_context, cancel)
                else
                  stream, tctx = execute_local_plan_stream(plan, cancel)
                  state.task_context = tctx
                end
              end
              state.stream = nil
              stream.each_batch do |batch|
                begin
                  cancel.check!
                  state.scanned_bytes += estimate_batch_bytes(batch)
                  enforce_pg_query_budgets!(state.task_context, state.scanned_bytes)
                  rows_sent += emit_batch_rows(writer.io, batch, 0, Int32::MAX, portal.result_formats)
                ensure
                  batch.release
                end
              end
              state.exhausted = true
              enforce_pg_query_budgets!(state.task_context, state.scanned_bytes)
              effective_scan = (tctx = state.task_context) ? Math.max(tctx.scanned_bytes, state.scanned_bytes) : state.scanned_bytes
              @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scan))
              writer.write_command_complete("SELECT #{rows_sent}")
            else
              stream = state.stream
              unless stream
                if (executor = @server.query_executor) && !PgCatalog.catalog_query?(state.bound_query)
                  stream = executor.call(state.bound_query, @tenant_context, cancel)
                else
                  stream, tctx = execute_local_plan_stream(plan, cancel)
                  state.task_context = tctx
                end
                state.stream = stream
              end

              sent = 0_i64
              while sent < max_rows
                cancel.check!
                batch = state.current_batch
                unless batch
                  batch = next_batch_from_stream(stream)
                  unless batch
                    state.exhausted = true
                    state.release
                    break
                  end
                  state.scanned_bytes += estimate_batch_bytes(batch)
                  begin
                    enforce_pg_query_budgets!(state.task_context, state.scanned_bytes)
                  rescue ex
                    batch.release
                    raise ex
                  end
                  state.current_batch = batch
                  state.current_row_offset = 0
                end

                remaining = (max_rows - sent).to_i32
                batch_rows = batch.row_count
                emitted = emit_batch_rows(writer.io, batch, state.current_row_offset, remaining, portal.result_formats)
                sent += emitted
                state.current_row_offset += emitted

                if state.current_row_offset >= batch_rows
                  state.current_batch = nil
                  state.current_row_offset = 0
                  batch.release
                end
              end

              if state.exhausted
                enforce_pg_query_budgets!(state.task_context, state.scanned_bytes)
                effective_scan = (tctx = state.task_context) ? Math.max(tctx.scanned_bytes, state.scanned_bytes) : state.scanned_bytes
                @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scan))
                writer.write_command_complete("SELECT #{sent}")
              else
                writer.write_portal_suspended
              end
            end
          rescue ex
            state.release
            raise ex
          ensure
            clear_active_cancel
            permit.try(&.release)
          end
        end

        # Creates and registers a `CancellationToken` (with active statement timeout) for the running query.
        private def register_active_cancel(ctx : ::PgWire::ConnectionContext) : CancellationToken
          token = CancellationToken.new(@statement_timeout)
          token.cancel if ctx.cancelled?
          @cancel_mutex.synchronize { @active_cancel = token }
          token
        end

        # Clears the currently registered active query `CancellationToken`.
        private def clear_active_cancel : Nil
          @cancel_mutex.synchronize { @active_cancel = nil }
        end

        # Pulls the next `Arrow::RecordBatch` from `stream`, skipping watermarks/barriers and raising on `StreamError`.
        private def next_batch_from_stream(stream : RecordBatchStream) : Arrow::RecordBatch?
          loop do
            msg = stream.next_message
            case msg
            when Arrow::RecordBatch
              return msg
            when EndOfStream
              return nil
            when StreamError
              raise msg.exception
            else
              # Skip Watermark / CheckpointBarrier
            end
          end
        end

        # Builds a `TaskContext` configured with tenant quota scan/memory limits and statement timeout.
        private def build_task_context(sess : Session, cancel : CancellationToken) : TaskContext
          quota_cfg = @server.quota_enforcer.try(&.quota_for(tenant_id))
          scan_limit = (quota_cfg && quota_cfg.max_query_scan_bytes > 0_i64) ? quota_cfg.max_query_scan_bytes : nil
          mem_limit = (quota_cfg && quota_cfg.max_query_memory_bytes > 0_i64) ? quota_cfg.max_query_memory_bytes : nil
          TaskContext.new(
            sess.runtime_env,
            cancel,
            max_groups: sess.config.max_groups,
            query_timeout: @statement_timeout || sess.config.query_timeout,
            disk_manager: sess.runtime_env.disk_manager,
            spill_memory_budget: sess.config.spill_memory_budget || sess.runtime_env.spill_memory_budget,
            scan_bytes_limit: scan_limit,
            memory_limit_bytes: mem_limit,
          )
        end

        # Compiles `plan` into a single-partition physical plan and starts streaming partition `0`.
        private def execute_local_plan_stream(plan : LogicalPlan, cancel : CancellationToken) : {RecordBatchStream, TaskContext}
          sess = active_session
          phys = sess.create_physical_plan(plan)
          if phys.output_partitions > 1
            phys = Physical::CoalescePartitionsExec.new(phys)
          end
          tctx = build_task_context(sess, cancel)
          {phys.execute(0, tctx), tctx}
        end

        # Estimates the byte size of `batch` for scan-budget accounting when stream scan bytes are unavailable.
        private def estimate_batch_bytes(batch : Arrow::RecordBatch) : Int64
          batch.row_count.to_i64 * Math.max(batch.schema.size, 1).to_i64 * 8_i64
        end

        # Checks per-query memory limits and tenant quota scan/memory budgets, raising on violation.
        private def enforce_pg_query_budgets!(tctx : TaskContext?, scanned_bytes : Int64) : Nil
          tctx.try(&.check_memory_limit!)
          if qe = @server.quota_enforcer
            effective_scan = tctx ? Math.max(tctx.scanned_bytes, scanned_bytes) : scanned_bytes
            query_mem = (tctx && tctx.memory_limit_bytes) ? tctx.memory_pool.used_bytes : 0_i64
            qe.enforce_query_budgets!(tenant_id, memory_bytes: query_mem, scan_bytes: effective_scan)
          end
        end

        # Executes `sql` through a custom `Server::QueryExecutor` and streams `RowDescription` + `DataRow`s to `io`.
        private def stream_executor_to_io(
          ctx : ::PgWire::ConnectionContext,
          io : IO,
          executor : Server::QueryExecutor,
          sql : String,
        ) : Int64
          permit = @server.quota_enforcer.try(&.acquire_query_slot!(tenant_id))
          cancel = register_active_cancel(ctx)
          rows_sent = 0_i64
          scanned_bytes = 0_i64
          stream : RecordBatchStream? = nil
          first_batch : Arrow::RecordBatch? = nil
          begin
            exec_stream = executor.call(sql, @tenant_context, cancel)
            stream = exec_stream
            first_batch = next_batch_from_stream(exec_stream)
            if fb = first_batch
              cancel.check!
              scanned_bytes += estimate_batch_bytes(fb)
              enforce_pg_query_budgets!(nil, scanned_bytes)
            end
            Wire.write_row_description(io, exec_stream.schema)
            if fb = first_batch
              first_batch = nil
              begin
                rows_sent += emit_batch_rows(io, fb, 0, Int32::MAX)
              ensure
                fb.release
              end
            end
            exec_stream.each_batch do |batch|
              begin
                cancel.check!
                scanned_bytes += estimate_batch_bytes(batch)
                enforce_pg_query_budgets!(nil, scanned_bytes)
                rows_sent += emit_batch_rows(io, batch, 0, Int32::MAX)
              ensure
                batch.release
              end
            end
            enforce_pg_query_budgets!(nil, scanned_bytes)
            @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: scanned_bytes))
          ensure
            first_batch.try(&.release)
            stream.try(&.close)
            clear_active_cancel
            permit.try(&.release)
          end
          rows_sent
        end

        # Executes `plan` locally and streams optional `RowDescription` plus `DataRow` messages to `io`.
        private def stream_plan_to_io(
          ctx : ::PgWire::ConnectionContext,
          io : IO,
          plan : LogicalPlan,
          send_row_desc : Bool = false,
        ) : Int64
          permit = @server.quota_enforcer.try(&.acquire_query_slot!(tenant_id))
          cancel = register_active_cancel(ctx)
          rows_sent = 0_i64
          scanned_bytes = 0_i64
          stream : RecordBatchStream? = nil
          first_batch : Arrow::RecordBatch? = nil
          begin
            exec_stream, tctx = execute_local_plan_stream(plan, cancel)
            stream = exec_stream
            first_batch = next_batch_from_stream(exec_stream)
            if fb = first_batch
              cancel.check!
              scanned_bytes += estimate_batch_bytes(fb)
              enforce_pg_query_budgets!(tctx, scanned_bytes)
            end
            Wire.write_row_description(io, plan.schema) if send_row_desc
            if fb = first_batch
              first_batch = nil
              begin
                rows_sent += emit_batch_rows(io, fb, 0, Int32::MAX)
              ensure
                fb.release
              end
            end
            exec_stream.each_batch do |batch|
              begin
                cancel.check!
                scanned_bytes += estimate_batch_bytes(batch)
                enforce_pg_query_budgets!(tctx, scanned_bytes)
                rows_sent += emit_batch_rows(io, batch, 0, Int32::MAX)
              ensure
                batch.release
              end
            end
            enforce_pg_query_budgets!(tctx, scanned_bytes)
            effective_scan = Math.max(tctx.scanned_bytes, scanned_bytes)
            @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scan))
          ensure
            first_batch.try(&.release)
            stream.try(&.close)
            clear_active_cancel
            permit.try(&.release)
          end
          rows_sent
        end

        # Encodes and writes up to `limit` logical rows from `batch` starting at `start_offset` to `io`.
        private def emit_batch_rows(
          io : IO,
          batch : Arrow::RecordBatch,
          start_offset : Int32,
          limit : Int32,
          result_formats : Array(::PgWire::FormatCode)? = nil,
        ) : Int32
          Wire.write_batch_data_rows(io, batch, start_offset, limit, @out_buf, @cell_buf, result_formats)
        end

        # Writes a complete `MetaResult` (optional `RowDescription`, `DataRow`s, and `CommandComplete`) to `io`.
        private def write_meta_result(io : IO, meta : MetaResult, send_row_desc : Bool) : Nil
          @out_buf.clear
          if meta.returns_rows?
            ::PgWire::Codec.write_row_description(@out_buf, meta.fields) if send_row_desc
            meta.rows.each do |row|
              ::PgWire::Codec.write_data_row_strings(@out_buf, row)
            end
          end
          ::PgWire::Codec.write_command_complete(@out_buf, meta.command_tag)
          io.write(@out_buf.to_slice)
          @out_buf.clear
        end

        # Recognizes common `psql` and PostgreSQL driver introspection/session commands.
        private def try_handle_meta_query(
          ctx : ::PgWire::ConnectionContext,
          sql : String,
          mutate : Bool = true,
        ) : MetaResult?
          trimmed = sql.strip.rstrip(';').strip
          return nil if trimmed.empty?

          first = trimmed.byte_at(0)
          if (first == 'S'.ord.to_u8 || first == 's'.ord.to_u8) && trimmed.bytesize > 12
            b1 = trimmed.byte_at(1)
            if b1 == 'E'.ord.to_u8 || b1 == 'e'.ord.to_u8
              b2 = trimmed.byte_at(2)
              if (b2 == 'L'.ord.to_u8 || b2 == 'l'.ord.to_u8) && has_sql_from_keyword?(trimmed)
                return nil
              end
            end
          end

          up = trimmed.upcase

          if up == "BEGIN" || up.starts_with?("BEGIN ") || up.starts_with?("START TRANSACTION")
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "BEGIN")
          end
          if up == "COMMIT" || up.starts_with?("COMMIT ") || up == "END" || up.starts_with?("END ")
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "COMMIT")
          end
          if up == "ROLLBACK" || up.starts_with?("ROLLBACK ") || up == "ABORT"
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "ROLLBACK")
          end
          if up.starts_with?("SAVEPOINT ")
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "SAVEPOINT")
          end
          if up.starts_with?("RELEASE ")
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "RELEASE")
          end

          if up.starts_with?("SET ")
            if mutate
              if m = /\ASET\s+(?:SESSION\s+|LOCAL\s+)?TIME\s+ZONE\s+(.+)\z/i.match(trimmed)
                val = strip_sql_quotes(m[1].strip)
                val = "UTC" if val.upcase == "DEFAULT" || val.upcase == "LOCAL"
                set_session_param(ctx, "TimeZone", val)
              elsif m = /\ASET\s+NAMES\s+(.+)\z/i.match(trimmed)
                set_session_param(ctx, "client_encoding", strip_sql_quotes(m[1].strip))
              elsif m = /\ASET\s+(?:SESSION\s+|LOCAL\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*(?:=|TO)\s*(.+)\z/i.match(trimmed)
                set_session_param(ctx, m[1], strip_sql_quotes(m[2].strip))
              end
            end
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "SET")
          end

          if up == "RESET ALL" || up.starts_with?("RESET ")
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "RESET")
          end

          if up.starts_with?("DEALLOCATE ")
            if mutate
              target = trimmed.sub(/\ADEALLOCATE\s+(?:PREPARE\s+)?/i, "").strip
              if target.upcase == "ALL"
                ctx.statements.clear
              else
                ctx.statements.delete(target.strip('"'))
              end
            end
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "DEALLOCATE")
          end

          if up.starts_with?("DISCARD ")
            if mutate
              ctx.statements.clear
              ctx.portals.clear
              release_all_portals
            end
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "DISCARD")
          end

          if /\ASHOW\s+TIME\s+ZONE\z/i.matches?(trimmed)
            val = lookup_session_param(ctx, "TimeZone")
            return MetaResult.new(
              [FieldDescription.new("TimeZone", OID_TEXT, 1_i16)],
              [[val.as(String?)]],
              "SHOW",
            )
          end

          if /\ASHOW\s+TRANSACTION\s+ISOLATION\s+LEVEL\z/i.matches?(trimmed)
            val = lookup_session_param(ctx, "transaction_isolation")
            return MetaResult.new(
              [FieldDescription.new("transaction_isolation", OID_TEXT, 1_i16)],
              [[val.as(String?)]],
              "SHOW",
            )
          end

          if m = /\ASHOW\s+([A-Za-z_][A-Za-z0-9_.]*)\z/i.match(trimmed)
            param = m[1]
            if param.upcase == "ALL"
              fields = [
                FieldDescription.new("name", OID_TEXT, 1_i16),
                FieldDescription.new("setting", OID_TEXT, 2_i16),
              ]
              rows = ctx.server_params.keys.sort!.map { |k| [k.as(String?), ctx.server_params[k].as(String?)] }
              return MetaResult.new(fields, rows, "SHOW")
            else
              val = lookup_session_param(ctx, param)
              fields = [FieldDescription.new(param.downcase, OID_TEXT, 1_i16)]
              return MetaResult.new(fields, [[val.as(String?)]], "SHOW")
            end
          end

          if up.starts_with?("SELECT ") && !/\bFROM\b/i.matches?(trimmed)
            if m = /\ASELECT\s+version\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "version"
              ver = "PostgreSQL #{@server.server_version}"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[ver.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+current_database\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "current_database"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[@database.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+current_schema\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "current_schema"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[active_session.default_schema_name.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+current_schemas\s*\(\s*(true|false)\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              include_implicit = m[1].downcase == "true"
              col = m[2]? || "current_schemas"
              val = include_implicit ? "{pg_catalog,#{active_session.default_schema_name}}" : "{#{active_session.default_schema_name}}"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[val.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+(?:current_user|session_user|user)(?:\s*\(\s*\))?(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "current_user"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[ctx.user.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+pg_backend_pid\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "pg_backend_pid"
              return MetaResult.new(
                [FieldDescription.new(col, OID_INT4, 1_i16)],
                [[ctx.backend_pid.to_s.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+pg_is_in_recovery\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "pg_is_in_recovery"
              return MetaResult.new(
                [FieldDescription.new(col, OID_BOOL, 1_i16)],
                [["f".as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+(?:pg_catalog\.)?pg_encoding_to_char\s*\(\s*([^)]+?)\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              arg = m[1].strip
              col = m[2]? || "pg_encoding_to_char"
              code = arg.to_i64? || 6_i64
              val = PgCatalog.encoding_to_char(code)
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[val.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+(?:pg_catalog\.)?current_setting\s*\(\s*'([^']+)'(?:\s*,\s*(?:true|false))?\s*\)(?:\s*::\s*([A-Za-z0-9_]+))?(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[3]? || "current_setting"
              val = lookup_session_param(ctx, m[1])
              cast_type = m[2]?.try(&.downcase)
              oid = case cast_type
                    when "int", "int4", "integer" then OID_INT4
                    when "bigint", "int8"         then OID_INT8
                    else                               OID_TEXT
                    end
              return MetaResult.new(
                [FieldDescription.new(col, oid, 1_i16)],
                [[val.as(String?)]],
                "SELECT 1",
              )
            end

            if m = /\ASELECT\s+(\d+)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[2]? || "?column?"
              return MetaResult.new(
                [FieldDescription.new(col, OID_INT4, 1_i16)],
                [[m[1].as(String?)]],
                "SELECT 1",
              )
            end
          end

          nil
        end

        # Zero-allocation ASCII word-boundary scan checking whether `sql` contains a `FROM` keyword.
        private def has_sql_from_keyword?(sql : String) : Bool
          bytes = sql.to_slice
          len = bytes.size
          i = 6
          while i + 4 <= len
            b0 = bytes[i]
            if b0 == 'F'.ord.to_u8 || b0 == 'f'.ord.to_u8
              b1 = bytes[i + 1]
              b2 = bytes[i + 2]
              b3 = bytes[i + 3]
              if (b1 == 'R'.ord.to_u8 || b1 == 'r'.ord.to_u8) &&
                 (b2 == 'O'.ord.to_u8 || b2 == 'o'.ord.to_u8) &&
                 (b3 == 'M'.ord.to_u8 || b3 == 'm'.ord.to_u8)
                prev_ok = i == 0 || !ascii_ident_byte?(bytes[i - 1])
                next_ok = (i + 4 == len) || !ascii_ident_byte?(bytes[i + 4])
                return true if prev_ok && next_ok
              end
            end
            i += 1
          end
          false
        end

        # Returns `true` if `b` is an ASCII SQL identifier character (`[A-Za-z0-9_]`).
        @[AlwaysInline]
        private def ascii_ident_byte?(b : UInt8) : Bool
          (b >= 'a'.ord.to_u8 && b <= 'z'.ord.to_u8) ||
            (b >= 'A'.ord.to_u8 && b <= 'Z'.ord.to_u8) ||
            (b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8) ||
            b == '_'.ord.to_u8
        end

        # Strips a single pair of enclosing single or double SQL quotes from `val`, if present.
        private def strip_sql_quotes(val : String) : String
          if val.size >= 2 && ((val.starts_with?('\'') && val.ends_with?('\'')) || (val.starts_with?('"') && val.ends_with?('"')))
            val[1..-2]
          else
            val
          end
        end

        # Looks up a session parameter by case-insensitive `name` in `ctx.server_params`.
        private def lookup_session_param(ctx : ::PgWire::ConnectionContext, name : String) : String
          low = name.downcase
          ctx.server_params.each do |k, v|
            return v if k.downcase == low
          end
          ""
        end

        # Updates a session parameter in `ctx.server_params`, also enforcing `statement_timeout` bounds.
        private def set_session_param(ctx : ::PgWire::ConnectionContext, name : String, value : String) : Nil
          low = name.downcase
          if low == "statement_timeout"
            if parsed = parse_pg_timeout(value)
              server_max = @server.query_timeout
              @statement_timeout = (server_max && parsed > server_max) ? server_max : parsed
            end
          end
          ctx.server_params.each_key do |k|
            if k.downcase == low
              ctx.server_params[k] = value
              return
            end
          end
          ctx.server_params[low] = value
        end

        # Parses a PostgreSQL `statement_timeout` value (`"500ms"`, `"5s"`, or integer milliseconds) into a `Time::Span`.
        private def parse_pg_timeout(value : String) : Time::Span?
          trimmed = value.strip.downcase
          return nil if trimmed.empty? || trimmed == "0" || trimmed == "0ms" || trimmed == "0s"
          if m = /\A(\d+)\s*ms\z/.match(trimmed)
            m[1].to_i64.milliseconds
          elsif m = /\A(\d+)\s*s\z/.match(trimmed)
            m[1].to_i64.seconds
          elsif m = /\A(\d+)\z/.match(trimmed)
            m[1].to_i64.milliseconds
          else
            nil
          end
        end

        # Executes the block, translating QueryFlow exceptions into structured `::PgWire::QueryError`s.
        private def with_pg_errors(&)
          yield
        rescue ex : IO::Error | ::PgWire::ProtocolError | ::PgWire::QueryError
          raise ex
        rescue ex
          raise ::PgWire::QueryError.new("ERROR", sqlstate_for(ex), ex.message || ex.class.name)
        end

        # Maps a QueryFlow or security exception to its corresponding PostgreSQL 5-character SQLSTATE code.
        private def sqlstate_for(ex : Exception) : String
          case ex
          when QueryTimeoutError, QueryCancelledError
            "57014"
          when Security::QuotaExceededError, ScanLimitError
            "53300"
          when MemoryLimitError
            "53200"
          when Security::AuthorizationError
            "42501"
          when Security::AuthenticationError
            "28P01"
          when SqlParser::ParseError
            "42601"
          when SchemaError
            (ex.message || "").includes?("Table ") ? "42P01" : "42000"
          else
            "42000"
          end
        end

        # Releases and clears all open `PortalState` entries on this connection.
        private def release_all_portals : Nil
          @portal_states.each_value(&.release)
          @portal_states.clear
        end
      end
    end

    # Backwards-compatible PostgreSQL Wire Protocol v3.0 TCP/TLS client backed by `::PgWire::Client`.
    #
    # ```
    # client = QueryFlow::PG::WireClient.connect("127.0.0.1", 5433, ssl_negotiate: false)
    # cols, rows = client.simple_query("SELECT 42 AS answer")
    # client.close
    # ```
    class WireClient
      # Underlying `::PgWire::Client` managing the wire connection.
      getter client : ::PgWire::Client

      # Connects to a PostgreSQL v3 server at `host:port`, performs startup and
      # optional SSL/password negotiation, and returns a ready `WireClient`.
      def self.connect(
        host : String,
        port : Int32,
        user : String = "queryflow",
        database : String = "queryflow",
        password : String? = nil,
        ssl_negotiate : Bool = true,
        application_name : String = "queryflow-client",
        ssl_context : OpenSSL::SSL::Context::Client? = nil,
        tenant_id : String? = nil,
      ) : WireClient
        ssl_mode = ssl_negotiate ? ::PgWire::Client::SslMode::Prefer : ::PgWire::Client::SslMode::Disable
        startup_params = tenant_id ? {"tenant_id" => tenant_id} : nil
        pg_client = wrap_errors do
          ::PgWire::Client.connect(
            host: host,
            port: port,
            user: user,
            database: database,
            password: password,
            ssl_mode: ssl_mode,
            ssl_context: ssl_context,
            application_name: application_name,
            startup_params: startup_params,
          )
        end
        new(pg_client)
      end

      # Wraps an already connected `::PgWire::Client`.
      def initialize(@client : ::PgWire::Client)
      end

      # Performs PostgreSQL v3 startup and optional SSL/password negotiation over
      # an existing connected `raw_socket`.
      def initialize(
        raw_socket : TCPSocket,
        user : String = "queryflow",
        database : String = "queryflow",
        password : String? = nil,
        ssl_negotiate : Bool = true,
        application_name : String = "queryflow-client",
        ssl_context : OpenSSL::SSL::Context::Client? = nil,
        tenant_id : String? = nil,
      )
        ssl_mode = ssl_negotiate ? ::PgWire::Client::SslMode::Prefer : ::PgWire::Client::SslMode::Disable
        startup_params = tenant_id ? {"tenant_id" => tenant_id} : nil
        @client = WireClient.wrap_errors do
          ::PgWire::Client.new(
            raw_socket: raw_socket,
            user: user,
            database: database,
            password: password,
            ssl_mode: ssl_mode,
            ssl_context: ssl_context,
            application_name: application_name,
            startup_params: startup_params,
          )
        end
      end

      # Returns the runtime `ParameterStatus` key/value pairs reported by the server.
      def server_params : Hash(String, String)
        @client.server_params
      end

      # Returns the backend process/connection ID from `BackendKeyData`.
      def backend_pid : Int32
        @client.backend_pid
      end

      # Returns the backend cancellation secret key from `BackendKeyData`.
      def backend_secret_key : Int32
        @client.backend_secret_key
      end

      # Returns `true` if the server declined SSL negotiation (`'N'`).
      def ssl_rejected? : Bool
        @client.ssl_rejected?
      end

      # Returns `true` if this connection is encrypted over TLS.
      def ssl_active? : Bool
        @client.ssl_active?
      end

      # Returns the `FieldDescription` array from the most recent query result.
      def last_fields : Array(FieldDescription)
        @client.last_fields
      end

      # Returns the `CommandComplete` tag from the most recent query.
      def last_command_tag : String
        @client.last_command_tag
      end

      # Returns the parameter OIDs returned by the most recent `ParameterDescription`.
      def last_param_oids : Array(Int32)
        @client.last_param_oids
      end

      # Returns the transaction status indicator from the latest `ReadyForQuery` (`'I'`, `'T'`, or `'E'`).
      def ready_status : Char
        @client.ready_status.to_char
      end

      # Sends an out-of-band PostgreSQL `CancelRequest` for the currently running query.
      def cancel : Nil
        @client.cancel
      end

      # Executes a Simple Query (`'Q'`) and returns `{column_names, rows}`.
      #
      # ```
      # cols, rows = client.simple_query("SELECT 1 AS n, 'ok' AS status")
      # cols # => ["n", "status"]
      # rows # => [["1", "ok"]]
      # ```
      def simple_query(sql : String) : {Array(String), Array(Array(String?))}
        WireClient.wrap_errors { @client.simple_query_strings(sql) }
      end

      # Executes a full Extended Query cycle (`Parse` -> `Bind` -> `Describe` -> `Execute`
      # -> optional `Close` -> `Sync`) and returns `{column_names, rows}`.
      #
      # ```
      # cols, rows = client.extended_query(
      #   "SELECT $1::int + $2::int AS sum",
      #   params: ["10", "32"],
      #   param_oids: [QueryFlow::PG::OID_INT4, QueryFlow::PG::OID_INT4],
      # )
      # ```
      def extended_query(
        sql : String,
        params : Array(String?) = [] of String?,
        param_oids : Array(Int32) = [] of Int32,
        statement_name : String = "",
        portal_name : String = "",
        max_rows : Int32 = 0,
        describe_target : Char = 'P',
        close_after : Bool = true,
      ) : {Array(String), Array(Array(String?))}
        res = WireClient.wrap_errors do
          @client.extended_query(
            sql: sql,
            params: params,
            param_oids: param_oids,
            statement_name: statement_name,
            portal_name: portal_name,
            max_rows: max_rows,
            describe_target: describe_target,
            close_after: close_after,
          )
        end
        {res.column_names, res.string_rows}
      end

      # Queues an Extended Query `Parse` (`'P'`) message for `statement_name`.
      def send_parse(
        statement_name : String,
        sql : String,
        param_oids : Array(Int32) = [] of Int32,
      ) : Nil
        @client.send_parse(statement_name, sql, param_oids)
      end

      # Queues an Extended Query `Bind` (`'B'`) message binding `params` to `portal_name`.
      def send_bind(
        portal_name : String,
        statement_name : String,
        params : Array(String?),
        param_formats : Array(Int16) = [] of Int16,
        result_formats : Array(Int16) = [] of Int16,
      ) : Nil
        raw = params.map { |p| p ? p.to_slice : nil }
        pf = param_formats.map { |f| ::PgWire::FormatCode.from_i16(f) }
        rf = result_formats.map { |f| ::PgWire::FormatCode.from_i16(f) }
        @client.send_bind(portal_name, statement_name, raw, pf, rf)
      end

      # Queues an Extended Query `Describe` (`'D'`) message (`target_type` `'S'` or `'P'`).
      def send_describe(target_type : Char, name : String) : Nil
        @client.send_describe(target_type, name)
      end

      # Queues an Extended Query `Execute` (`'E'`) message for `portal_name` with optional `max_rows`.
      def send_execute(portal_name : String, max_rows : Int32 = 0) : Nil
        @client.send_execute(portal_name, max_rows)
      end

      # Queues an Extended Query `Close` (`'C'`) message (`target_type` `'S'` or `'P'`).
      def send_close(target_type : Char, name : String) : Nil
        @client.send_close(target_type, name)
      end

      # Queues a PostgreSQL `Flush` (`'H'`) message requesting the server to flush buffered replies.
      def send_flush : Nil
        @client.send_flush
      end

      # Queues a PostgreSQL `Sync` (`'S'`) message closing the current extended-query pipeline.
      def send_sync : Nil
        @client.send_sync
      end

      # Flushes the underlying client output buffer to the network socket.
      def flush : Nil
        @client.flush
      end

      # Reads the next raw typed backend wire message `{tag, payload}`, or `nil` on EOF.
      def read_message : {Char, Bytes}?
        @client.read_message
      end

      # Executes a `COPY ... FROM STDIN` statement, yielding a `::PgWire::CopyOutWriter`
      # and returning the final `CommandComplete` tag.
      def copy_in(sql : String, &block : ::PgWire::CopyOutWriter ->) : String
        WireClient.wrap_errors { @client.copy_in(sql, &block) }
      end

      # Executes a `COPY ... TO STDOUT` statement, yielding each raw `CopyData` chunk
      # and returning the final `CommandComplete` tag.
      def copy_out(sql : String, &block : Bytes ->) : String
        WireClient.wrap_errors { @client.copy_out(sql, &block) }
      end

      # Sends a PostgreSQL `Terminate` (`'X'`) message and closes the client socket.
      def close : Nil
        @client.close
      end

      # Executes the block, translating `::PgWire` query/auth/protocol errors into `QueryFlow::PG::QueryError` or `QueryFlow::Error`.
      protected def self.wrap_errors(&)
        yield
      rescue ex : ::PgWire::QueryError
        raise QueryError.new(ex.severity, ex.sqlstate, ex.server_message)
      rescue ex : ::PgWire::AuthError
        raise QueryError.new("FATAL", ex.sqlstate, ex.message || "authentication failed")
      rescue ex : ::PgWire::ProtocolError
        raise QueryFlow::Error.new(ex.message || "PostgreSQL protocol error")
      end
    end
  end
end
