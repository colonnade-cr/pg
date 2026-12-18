require "openssl"
require "socket"
require "random/secure"
require "set"
require "querious-engine"
require "querious-metrics"

module Querious
  module PG
    # PostgreSQL wire protocol v3.0 startup / request codes.
    PROTOCOL_VERSION_3  =    196_608_i32 # (3 << 16) | 0
    SSL_REQUEST_CODE    = 80_877_103_i32
    CANCEL_REQUEST_CODE = 80_877_102_i32

    # Standard PostgreSQL type OIDs.
    OID_UNKNOWN     =    0_i32
    OID_BOOL        =   16_i32
    OID_BYTEA       =   17_i32
    OID_INT8        =   20_i32
    OID_INT2        =   21_i32
    OID_INT4        =   23_i32
    OID_TEXT        =   25_i32
    OID_FLOAT4      =  700_i32
    OID_FLOAT8      =  701_i32
    OID_DATE        = 1082_i32
    OID_TIMESTAMP   = 1114_i32
    OID_TIMESTAMPTZ = 1184_i32
    OID_NUMERIC     = 1700_i32

    # Authentication message sub-codes.
    AUTH_OK                 = 0_i32
    AUTH_CLEARTEXT_PASSWORD = 3_i32

    # Maps a Querious `Columnar::DataType` to its PostgreSQL wire type OID.
    def self.type_oid(data_type : Columnar::DataType) : Int32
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
      case oid
      when OID_BOOL then 1_i16
      when OID_INT2 then 2_i16
      when OID_INT4, OID_FLOAT4, OID_DATE
        4_i16
      when OID_INT8, OID_FLOAT8, OID_TIMESTAMP, OID_TIMESTAMPTZ
        8_i16
      else
        -1_i16
      end
    end

    # Maps a Querious `Columnar::DataType` to its PostgreSQL `typlen`.
    def self.type_size(data_type : Columnar::DataType) : Int16
      oid_size(type_oid(data_type))
    end

    # Structured PostgreSQL `ErrorResponse` exception raised by `WireClient`.
    class QueryError < Querious::Error
      getter severity : String
      getter sqlstate : String
      getter server_message : String

      def initialize(@severity : String, @sqlstate : String, @server_message : String)
        super("PG #{@severity} [#{@sqlstate}]: #{@server_message}")
      end
    end

    # Single column entry inside a PostgreSQL `RowDescription` (`'T'`) message.
    struct FieldDescription
      getter name : String
      getter table_oid : Int32
      getter attr_num : Int16
      getter type_oid : Int32
      getter type_size : Int16
      getter type_modifier : Int32
      getter format_code : Int16

      def initialize(
        @name : String,
        @type_oid : Int32,
        @attr_num : Int16 = 0_i16,
        @table_oid : Int32 = 0_i32,
        type_size : Int16? = nil,
        @type_modifier : Int32 = -1_i32,
        @format_code : Int16 = 0_i16,
      )
        @type_size = type_size || PG.oid_size(@type_oid)
      end

      def self.from_schema(schema : Columnar::Schema, result_formats : Array(Int16)? = nil) : Array(FieldDescription)
        Array(FieldDescription).new(schema.size) do |idx|
          field = schema[idx]
          oid = PG.type_oid(field.data_type)
          fmt = Wire.resolve_format_code(result_formats, idx)
          new(
            name: field.name,
            type_oid: oid,
            attr_num: (idx + 1).to_i16,
            table_oid: 0_i32,
            type_size: PG.oid_size(oid),
            type_modifier: -1_i32,
            format_code: fmt
          )
        end
      end
    end

    # Low-level PostgreSQL Wire Protocol v3 big-endian framing & encoding helpers.
    module Wire
      extend self

      def read_cstring(io : IO) : String
        buf = IO::Memory.new
        loop do
          b = io.read_byte
          raise IO::EOFError.new("Unexpected EOF while reading C-string") unless b
          break if b == 0_u8
          buf.write_byte(b)
        end
        buf.to_s
      end

      def write_cstring(io : IO, value : String) : Nil
        io.write(value.to_slice)
        io.write_byte(0_u8)
      end

      # Reads an untyped startup/SSL/cancel packet: `[len: Int32][code: Int32][body]`.
      # Returns `nil` on clean EOF before the first byte.
      def read_startup_packet(io : IO) : {Int32, Bytes}?
        len_buf = uninitialized UInt8[4]
        filled = 0
        while filled < 4
          n = io.read(len_buf.to_slice[filled..])
          return nil if n == 0 && filled == 0
          raise IO::EOFError.new("Truncated PostgreSQL startup packet") if n == 0
          filled += n
        end

        total_len = IO::ByteFormat::BigEndian.decode(Int32, len_buf.to_slice)
        if total_len < 8 || total_len > 65_536
          raise Error.new("Invalid PostgreSQL startup packet length: #{total_len}")
        end

        code = io.read_bytes(Int32, IO::ByteFormat::BigEndian)
        body_len = total_len - 8
        payload = Bytes.new(body_len)
        io.read_fully(payload) if body_len > 0
        {code, payload}
      end

      # Parses null-terminated `key\0value\0...\0` startup parameters.
      def parse_startup_params(payload : Bytes) : Hash(String, String)
        params = {} of String => String
        reader = IO::Memory.new(payload, writable: false)
        while reader.pos < payload.size
          key = read_cstring(reader)
          break if key.empty?
          break if reader.pos >= payload.size
          val = read_cstring(reader)
          params[key] = val
        end
        params
      end

      MAX_MESSAGE_BYTES = 64 * 1024 * 1024

      # Reads a typed message `[type: UInt8][len: Int32][payload]`.
      # Returns `nil` on clean EOF before the type byte.
      def read_typed_message(io : IO, max_message_bytes : Int32 = MAX_MESSAGE_BYTES) : {Char, Bytes}?
        hdr = uninitialized UInt8[5]
        filled = 0
        while filled < 5
          n = io.read(hdr.to_slice[filled..])
          return nil if n == 0 && filled == 0
          raise IO::EOFError.new("Unexpected EOF while reading PostgreSQL message header") if n == 0
          filled += n
        end
        len = IO::ByteFormat::BigEndian.decode(Int32, hdr.to_slice[1, 4])
        if len < 4 || len > max_message_bytes
          raise Error.new("Invalid PostgreSQL message length: #{len}")
        end
        body_len = len - 4
        if io.is_a?(IO::Memory) && body_len > io.bytesize - io.pos
          raise IO::EOFError.new("PostgreSQL message length #{body_len} exceeds remaining buffer (#{io.bytesize - io.pos})")
        end
        payload = body_len > 0 ? Bytes.new(body_len) : Bytes.empty
        io.read_fully(payload) if body_len > 0
        {hdr[0].chr, payload}
      end

      # Reads a typed message reusing `scratch` to avoid per-message `Bytes` allocations.
      # Returns `{type_char, payload_slice, scratch_buf}` or `nil` on clean EOF.
      def read_typed_message_into(io : IO, scratch : Bytes, max_message_bytes : Int32 = MAX_MESSAGE_BYTES) : {Char, Bytes, Bytes}?
        hdr = uninitialized UInt8[5]
        filled = 0
        while filled < 5
          n = io.read(hdr.to_slice[filled..])
          return nil if n == 0 && filled == 0
          raise IO::EOFError.new("Unexpected EOF while reading PostgreSQL message header") if n == 0
          filled += n
        end
        len = IO::ByteFormat::BigEndian.decode(Int32, hdr.to_slice[1, 4])
        if len < 4 || len > max_message_bytes
          raise Error.new("Invalid PostgreSQL message length: #{len}")
        end
        body_len = len - 4
        if body_len == 0
          return {hdr[0].chr, Bytes.empty, scratch}
        end
        if io.is_a?(IO::Memory) && body_len > io.bytesize - io.pos
          raise IO::EOFError.new("PostgreSQL message length #{body_len} exceeds remaining buffer (#{io.bytesize - io.pos})")
        end
        buf = scratch
        if body_len > buf.size
          doubled = Math.min(buf.size.to_i64 * 2_i64, max_message_bytes.to_i64).to_i32
          new_cap = Math.max(body_len, doubled)
          buf = Bytes.new(new_cap)
        end
        payload = buf[0, body_len]
        io.read_fully(payload)
        {hdr[0].chr, payload, buf}
      end

      def write_message(io : IO, type : Char, payload : Bytes = Bytes.empty) : Nil
        hdr = uninitialized UInt8[5]
        hdr[0] = type.ord.to_u8
        IO::ByteFormat::BigEndian.encode((payload.size + 4).to_i32, hdr.to_slice[1, 4])
        io.write(hdr.to_slice)
        io.write(payload) unless payload.empty?
      end

      def write_message(io : IO, type : Char, & : IO::Memory ->) : Nil
        buf = IO::Memory.new
        yield buf
        write_message(io, type, buf.to_slice)
      end

      def write_auth_ok(io : IO) : Nil
        write_message(io, 'R') do |buf|
          buf.write_bytes(AUTH_OK, IO::ByteFormat::BigEndian)
        end
      end

      def write_auth_cleartext_password(io : IO) : Nil
        write_message(io, 'R') do |buf|
          buf.write_bytes(AUTH_CLEARTEXT_PASSWORD, IO::ByteFormat::BigEndian)
        end
      end

      def write_parameter_status(io : IO, name : String, value : String) : Nil
        write_message(io, 'S') do |buf|
          write_cstring(buf, name)
          write_cstring(buf, value)
        end
      end

      def write_backend_key_data(io : IO, pid : Int32, secret_key : Int32) : Nil
        write_message(io, 'K') do |buf|
          buf.write_bytes(pid, IO::ByteFormat::BigEndian)
          buf.write_bytes(secret_key, IO::ByteFormat::BigEndian)
        end
      end

      def write_ready_for_query(io : IO, status : Char = 'I') : Nil
        msg = StaticArray['Z'.ord.to_u8, 0_u8, 0_u8, 0_u8, 5_u8, status.ord.to_u8]
        io.write(msg.to_slice)
      end

      def write_row_description(io : IO, fields : Array(FieldDescription)) : Nil
        write_message(io, 'T') do |buf|
          buf.write_bytes(fields.size.to_i16, IO::ByteFormat::BigEndian)
          fields.each do |f|
            write_cstring(buf, f.name)
            buf.write_bytes(f.table_oid, IO::ByteFormat::BigEndian)
            buf.write_bytes(f.attr_num, IO::ByteFormat::BigEndian)
            buf.write_bytes(f.type_oid, IO::ByteFormat::BigEndian)
            buf.write_bytes(f.type_size, IO::ByteFormat::BigEndian)
            buf.write_bytes(f.type_modifier, IO::ByteFormat::BigEndian)
            buf.write_bytes(f.format_code, IO::ByteFormat::BigEndian)
          end
        end
      end

      def write_row_description(io : IO, schema : Columnar::Schema, result_formats : Array(Int16)? = nil) : Nil
        write_row_description(io, FieldDescription.from_schema(schema, result_formats))
      end

      PG_EPOCH_UNIX_DAYS   =              10_957_i32
      PG_EPOCH_UNIX_MICROS = 946_684_800_000_000_i64

      @[AlwaysInline]
      def resolve_format_code(result_formats : Array(Int16)?, col_idx : Int32) : Int16
        return 0_i16 unless fmts = result_formats
        return 0_i16 if fmts.empty?
        return fmts[0] if fmts.size == 1
        col_idx < fmts.size ? fmts[col_idx] : 0_i16
      end

      def write_data_row_strings(io : IO, values : Array(String?)) : Nil
        write_message(io, 'D') do |buf|
          buf.write_bytes(values.size.to_i16, IO::ByteFormat::BigEndian)
          values.each do |val|
            if val.nil?
              buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
            else
              slice = val.to_slice
              buf.write_bytes(slice.size.to_i32, IO::ByteFormat::BigEndian)
              buf.write(slice)
            end
          end
        end
      end

      # Column encoding kind hoisted once per batch to avoid per-cell union dispatch.
      private enum CellEncKind : UInt8
        BoolText
        Utf8Text
        Int64Text
        Int32Text
        Int16Text
        Int8Text
        Uint64Text
        Uint32Text
        Uint16Text
        Uint8Text
        Float64Text
        Float32Text
        Date32Text
        TimestampText
        BinaryGeneric
      end

      private struct ColEncoder
        getter col : Columnar::ColumnArray
        getter kind : CellEncKind
        getter? is_const : Bool
        getter? has_nulls : Bool

        def initialize(@col : Columnar::ColumnArray, @kind : CellEncKind, @is_const : Bool, @has_nulls : Bool)
        end
      end

      private def build_col_encoders(
        cols : Array(Columnar::ColumnArray),
        result_formats : Array(Int16)?,
      ) : Array(ColEncoder)
        Array(ColEncoder).new(cols.size) do |col_idx|
          raw_col = cols[col_idx]
          is_const = false
          eff_col = raw_col
          while eff_col.is_a?(Columnar::ConstantArray)
            is_const = true
            eff_col = eff_col.value
          end
          has_nulls = !eff_col.validity.nil?
          fmt = resolve_format_code(result_formats, col_idx)
          kind = if fmt == 1_i16
                   CellEncKind::BinaryGeneric
                 else
                   case eff_col
                   when Columnar::BooleanArray  then CellEncKind::BoolText
                   when Columnar::Utf8ViewArray then CellEncKind::Utf8Text
                   when Columnar::Int64Array
                     eff_col.data_type.kind.timestamp? ? CellEncKind::TimestampText : CellEncKind::Int64Text
                   when Columnar::Int32Array
                     eff_col.data_type.kind.date32? ? CellEncKind::Date32Text : CellEncKind::Int32Text
                   when Columnar::Int16Array   then CellEncKind::Int16Text
                   when Columnar::Int8Array    then CellEncKind::Int8Text
                   when Columnar::UInt64Array  then CellEncKind::Uint64Text
                   when Columnar::UInt32Array  then CellEncKind::Uint32Text
                   when Columnar::UInt16Array  then CellEncKind::Uint16Text
                   when Columnar::UInt8Array   then CellEncKind::Uint8Text
                   when Columnar::Float64Array then CellEncKind::Float64Text
                   when Columnar::Float32Array then CellEncKind::Float32Text
                   else
                     raise UnsupportedError.new("PG wire text encoding does not support #{eff_col.class}")
                   end
                 end
          ColEncoder.new(eff_col, kind, is_const, has_nulls)
        end
      end

      @[AlwaysInline]
      private def write_be32(buf : IO::Memory, val : Int32) : Nil
        b = uninitialized UInt8[4]
        IO::ByteFormat::BigEndian.encode(val, b.to_slice)
        buf.write(b.to_slice)
      end

      @[AlwaysInline]
      private def write_i64_text_cell(out_buf : IO::Memory, val : Int64) : Nil
        # Format Int64 in base-10 directly into a 28-byte stack buffer (4-byte len prefix + up to 20 digits)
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

      NULL_CELL_BYTES  = StaticArray[0xFF_u8, 0xFF_u8, 0xFF_u8, 0xFF_u8]
      BOOL_TRUE_BYTES  = StaticArray[0x00_u8, 0x00_u8, 0x00_u8, 0x01_u8, 't'.ord.to_u8]
      BOOL_FALSE_BYTES = StaticArray[0x00_u8, 0x00_u8, 0x00_u8, 0x01_u8, 'f'.ord.to_u8]
      ZERO_LEN_BYTES   = StaticArray[0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]

      @[AlwaysInline]
      private def write_encoded_row(
        out_buf : IO::Memory,
        cell_buf : IO::Memory,
        encoders : Array(ColEncoder),
        phys_row : Int32,
      ) : Nil
        msg_start = out_buf.pos
        # Write 7-byte DataRow header: 'D', placeholder len(4), col_count(2)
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
            b = col.unsafe_as(Columnar::BooleanArray).raw_value(row)
            out_buf.write((b ? BOOL_TRUE_BYTES : BOOL_FALSE_BYTES).to_slice)
          when .utf8_text?
            bytes = col.unsafe_as(Columnar::Utf8ViewArray).raw_bytes(row)
            write_be32(out_buf, bytes.size.to_i32)
            out_buf.write(bytes) unless bytes.empty?
          when .int64_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Columnar::Int64Array).values_ptr[row])
          when .int32_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Columnar::Int32Array).values_ptr[row].to_i64)
          when .int16_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Columnar::Int16Array).values_ptr[row].to_i64)
          when .int8_text?
            write_i64_text_cell(out_buf, col.unsafe_as(Columnar::Int8Array).values_ptr[row].to_i64)
          when .uint64_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Columnar::UInt64Array).values_ptr[row])
          when .uint32_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Columnar::UInt32Array).values_ptr[row].to_u64)
          when .uint16_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Columnar::UInt16Array).values_ptr[row].to_u64)
          when .uint8_text?
            write_u64_text_cell(out_buf, col.unsafe_as(Columnar::UInt8Array).values_ptr[row].to_u64)
          when .float64_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            format_float(col.unsafe_as(Columnar::Float64Array).values_ptr[row], out_buf)
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          when .float32_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            format_float(col.unsafe_as(Columnar::Float32Array).values_ptr[row], out_buf)
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          when .date32_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            days = col.unsafe_as(Columnar::Int32Array).values_ptr[row].to_i64
            Time.unix(days * 86_400_i64).to_s(out_buf, "%Y-%m-%d")
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          when .timestamp_text?
            len_pos = out_buf.pos
            out_buf.write(ZERO_LEN_BYTES.to_slice)
            cell_start = out_buf.pos
            arr = col.unsafe_as(Columnar::Int64Array)
            format_timestamp(arr.values_ptr[row], arr.data_type.time_unit, out_buf)
            cell_len = (out_buf.pos - cell_start).to_i32
            IO::ByteFormat::BigEndian.encode(cell_len, Slice.new(out_buf.buffer + len_pos, 4))
          else # BinaryGeneric
            write_column_cell_binary(out_buf, cell_buf, col, row)
          end
        end

        msg_len = (out_buf.pos - msg_start - 1).to_i32
        IO::ByteFormat::BigEndian.encode(msg_len, Slice.new(out_buf.buffer + msg_start + 1, 4))
      end

      # Batched zero-alloc encoder emitting up to `limit` logical rows from `batch`
      # into `io` in large 60 KiB chunks via `out_buf`.
      def write_batch_data_rows(
        io : IO,
        batch : Columnar::RecordBatch,
        start_offset : Int32,
        limit : Int32,
        out_buf : IO::Memory,
        cell_buf : IO::Memory,
        result_formats : Array(Int16)? = nil,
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
        batch : Columnar::RecordBatch,
        phys_row : Int32,
        row_buf : IO::Memory,
        cell_buf : IO::Memory,
        result_formats : Array(Int16)? = nil,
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
        write_message(io, 'D', row_buf.to_slice)
      end

      private def write_column_cell_binary(
        row_buf : IO::Memory,
        cell_buf : IO::Memory,
        col : Columnar::ColumnArray,
        row : Int32,
      ) : Nil
        if col.null?(row)
          row_buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
          return
        end

        case col
        when Columnar::ConstantArray
          write_column_cell_binary(row_buf, cell_buf, col.value, 0)
        when Columnar::BooleanArray
          row_buf.write_bytes(1_i32, IO::ByteFormat::BigEndian)
          row_buf.write_byte(col.raw_value(row) ? 1_u8 : 0_u8)
        when Columnar::Utf8ViewArray
          bytes = col.raw_bytes(row)
          row_buf.write_bytes(bytes.size.to_i32, IO::ByteFormat::BigEndian)
          row_buf.write(bytes)
        when Columnar::Int8Array
          row_buf.write_bytes(2_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i16, IO::ByteFormat::BigEndian)
        when Columnar::Int16Array
          row_buf.write_bytes(2_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row), IO::ByteFormat::BigEndian)
        when Columnar::UInt8Array
          row_buf.write_bytes(2_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i16, IO::ByteFormat::BigEndian)
        when Columnar::Int32Array
          row_buf.write_bytes(4_i32, IO::ByteFormat::BigEndian)
          if col.data_type.kind.date32?
            row_buf.write_bytes(col.raw_value(row) - PG_EPOCH_UNIX_DAYS, IO::ByteFormat::BigEndian)
          else
            row_buf.write_bytes(col.raw_value(row), IO::ByteFormat::BigEndian)
          end
        when Columnar::UInt16Array
          row_buf.write_bytes(4_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i32, IO::ByteFormat::BigEndian)
        when Columnar::Int64Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          if col.data_type.kind.timestamp?
            raw = col.raw_value(row)
            unix_us = case col.data_type.time_unit
                      when Columnar::TimeUnit::Second      then raw * 1_000_000_i64
                      when Columnar::TimeUnit::Millisecond then raw * 1_000_i64
                      when Columnar::TimeUnit::Microsecond then raw
                      else                                      raw // 1_000_i64
                      end
            row_buf.write_bytes(unix_us - PG_EPOCH_UNIX_MICROS, IO::ByteFormat::BigEndian)
          else
            row_buf.write_bytes(col.raw_value(row), IO::ByteFormat::BigEndian)
          end
        when Columnar::UInt32Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i64, IO::ByteFormat::BigEndian)
        when Columnar::UInt64Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).to_i64!, IO::ByteFormat::BigEndian)
        when Columnar::Float32Array
          row_buf.write_bytes(4_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).unsafe_as(UInt32), IO::ByteFormat::BigEndian)
        when Columnar::Float64Array
          row_buf.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          row_buf.write_bytes(col.raw_value(row).unsafe_as(UInt64), IO::ByteFormat::BigEndian)
        else
          write_column_cell(row_buf, cell_buf, col, row)
        end
      end

      private def write_column_cell(
        row_buf : IO::Memory,
        cell_buf : IO::Memory,
        col : Columnar::ColumnArray,
        row : Int32,
      ) : Nil
        if col.null?(row)
          row_buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
          return
        end

        case col
        when Columnar::ConstantArray
          write_column_cell(row_buf, cell_buf, col.value, 0)
        when Columnar::BooleanArray
          row_buf.write_bytes(1_i32, IO::ByteFormat::BigEndian)
          row_buf.write_byte((col.raw_value(row) ? 't' : 'f').ord.to_u8)
        when Columnar::Utf8ViewArray
          bytes = col.raw_bytes(row)
          row_buf.write_bytes(bytes.size.to_i32, IO::ByteFormat::BigEndian)
          row_buf.write(bytes)
        when Columnar::Int8Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::Int16Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::Int32Array
          cell_buf.clear
          if col.data_type.kind.date32?
            days = col.raw_value(row).to_i64
            Time.unix(days * 86_400_i64).to_s(cell_buf, "%Y-%m-%d")
          else
            cell_buf << col.raw_value(row)
          end
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::Int64Array
          cell_buf.clear
          if col.data_type.kind.timestamp?
            format_timestamp(col.raw_value(row), col.data_type.time_unit, cell_buf)
          else
            cell_buf << col.raw_value(row)
          end
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::UInt8Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::UInt16Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::UInt32Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::UInt64Array
          cell_buf.clear
          cell_buf << col.raw_value(row)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::Float32Array
          cell_buf.clear
          format_float(col.raw_value(row), cell_buf)
          emit_cell_buf(row_buf, cell_buf)
        when Columnar::Float64Array
          cell_buf.clear
          format_float(col.raw_value(row), cell_buf)
          emit_cell_buf(row_buf, cell_buf)
        else
          raise UnsupportedError.new("PG wire text encoding does not support #{col.class}")
        end
      end

      @[AlwaysInline]
      private def emit_cell_buf(row_buf : IO::Memory, cell_buf : IO::Memory) : Nil
        slice = cell_buf.to_slice
        row_buf.write_bytes(slice.size.to_i32, IO::ByteFormat::BigEndian)
        row_buf.write(slice)
      end

      private def format_float(v : Float32 | Float64, io : IO) : Nil
        if v.nan?
          io << "NaN"
        elsif v.infinite?
          io << (v > 0 ? "Infinity" : "-Infinity")
        else
          io << v
        end
      end

      private def format_timestamp(raw : Int64, unit : Columnar::TimeUnit?, io : IO) : Nil
        t = case unit
            when Columnar::TimeUnit::Second
              Time.unix(raw)
            when Columnar::TimeUnit::Millisecond
              secs = raw // 1_000_i64
              rem_ms = raw % 1_000_i64
              Time.unix(secs) + Time::Span.new(nanoseconds: (rem_ms * 1_000_000_i64).to_i32)
            when Columnar::TimeUnit::Microsecond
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

      def write_command_complete(io : IO, tag : String) : Nil
        write_message(io, 'C') { |buf| write_cstring(buf, tag) }
      end

      def write_empty_query_response(io : IO) : Nil
        write_message(io, 'I')
      end

      def write_parse_complete(io : IO) : Nil
        write_message(io, '1')
      end

      def write_bind_complete(io : IO) : Nil
        write_message(io, '2')
      end

      def write_close_complete(io : IO) : Nil
        write_message(io, '3')
      end

      def write_no_data(io : IO) : Nil
        write_message(io, 'n')
      end

      def write_portal_suspended(io : IO) : Nil
        write_message(io, 's')
      end

      def write_parameter_description(io : IO, param_oids : Array(Int32)) : Nil
        write_message(io, 't') do |buf|
          buf.write_bytes(param_oids.size.to_i16, IO::ByteFormat::BigEndian)
          param_oids.each { |oid| buf.write_bytes(oid, IO::ByteFormat::BigEndian) }
        end
      end

      def write_error_response(
        io : IO,
        message : String,
        sqlstate : String = "42000",
        severity : String = "ERROR",
      ) : Nil
        write_message(io, 'E') do |buf|
          buf.write_byte('S'.ord.to_u8)
          write_cstring(buf, severity)
          buf.write_byte('V'.ord.to_u8)
          write_cstring(buf, severity)
          buf.write_byte('C'.ord.to_u8)
          write_cstring(buf, sqlstate)
          buf.write_byte('M'.ord.to_u8)
          write_cstring(buf, message)
          buf.write_byte(0_u8)
        end
      end

      def parse_row_description(payload : Bytes) : Array(FieldDescription)
        reader = IO::Memory.new(payload, writable: false)
        count = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
        if count < 0 || count * 19 > payload.size - reader.pos
          raise Error.new("Invalid PostgreSQL RowDescription field count: #{count}")
        end
        Array(FieldDescription).new(count) do
          name = read_cstring(reader)
          table_oid = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
          attr_num = reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          type_oid = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
          type_size = reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          type_mod = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
          fmt = reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          FieldDescription.new(name, type_oid, attr_num, table_oid, type_size, type_mod, fmt)
        end
      end

      def parse_data_row(payload : Bytes) : Array(String?)
        ptr = payload.to_unsafe
        total = payload.size
        raise IO::EOFError.new("Truncated DataRow header") if total < 2
        count = IO::ByteFormat::BigEndian.decode(Int16, Slice.new(ptr, 2)).to_i32
        pos = 2
        if count < 0 || count * 4 > total - pos
          raise Error.new("Invalid PostgreSQL DataRow field count: #{count}")
        end
        Array(String?).new(count) do
          raise IO::EOFError.new("Truncated DataRow field length") if pos + 4 > total
          len = IO::ByteFormat::BigEndian.decode(Int32, Slice.new(ptr + pos, 4))
          pos += 4
          if len < 0
            nil
          elsif len == 0
            ""
          else
            raise IO::EOFError.new("Truncated DataRow field payload") if len.to_i64 > (total - pos).to_i64
            val = if len == 1
                    b = ptr[pos]
                    if b == 't'.ord.to_u8
                      "t"
                    elsif b == 'f'.ord.to_u8
                      "f"
                    else
                      String.new(ptr + pos, 1)
                    end
                  else
                    String.new(ptr + pos, len)
                  end
            pos += len
            val
          end
        end
      end

      def parse_parameter_description(payload : Bytes) : Array(Int32)
        reader = IO::Memory.new(payload, writable: false)
        count = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
        if count < 0 || count * 4 > payload.size - reader.pos
          raise Error.new("Invalid PostgreSQL ParameterDescription count: #{count}")
        end
        Array(Int32).new(count) do
          reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
        end
      end

      def parse_error_response(payload : Bytes) : QueryError
        reader = IO::Memory.new(payload, writable: false)
        severity = "ERROR"
        sqlstate = "42000"
        message = ""
        loop do
          code_byte = reader.read_byte
          break unless code_byte
          break if code_byte == 0_u8
          val = read_cstring(reader)
          case code_byte.chr
          when 'S' then severity = val
          when 'C' then sqlstate = val
          when 'M' then message = val
          end
        end
        QueryError.new(severity, sqlstate, message)
      end
    end

    # Lexical SQL helpers for statement splitting and `$1`, `$2`, ... parameter substitution.
    module SqlParams
      extend self

      INT_REGEX   = /\A[+-]?\d+\z/
      FLOAT_REGEX = /\A[+-]?(?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?\z|\A[+-]?\d+[eE][+-]?\d+\z/

      # Splits a Simple Query string into individual statements on top-level `;`
      # while respecting quoted strings, quoted identifiers, and comments.
      def split_statements(sql : String) : Array(String)
        stmts = [] of String
        start = 0
        i = 0
        len = sql.bytesize

        while i < len
          ch = sql.byte_at(i).chr
          if ch == '\''
            i = skip_quoted(sql, i, '\'')
          elsif ch == '"'
            i = skip_quoted(sql, i, '"')
          elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
            i = skip_line_comment(sql, i)
          elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
            i = skip_block_comment(sql, i)
          elsif ch == ';'
            seg = sql.byte_slice(start, i - start).strip
            stmts << seg unless seg.empty?
            i += 1
            start = i
          else
            i += 1
          end
        end

        tail = sql.byte_slice(start, len - start).strip
        stmts << tail unless tail.empty?
        stmts
      end

      # Returns the highest `$N` placeholder index found outside literals/comments.
      def max_param_index(sql : String) : Int32
        max_idx = 0
        i = 0
        len = sql.bytesize

        while i < len
          ch = sql.byte_at(i).chr
          if ch == '\''
            i = skip_quoted(sql, i, '\'')
          elsif ch == '"'
            i = skip_quoted(sql, i, '"')
          elsif ch == '-' && i + 1 < len && sql.byte_at(i + 1) == '-'.ord
            i = skip_line_comment(sql, i)
          elsif ch == '/' && i + 1 < len && sql.byte_at(i + 1) == '*'.ord
            i = skip_block_comment(sql, i)
          elsif ch == '$' && i + 1 < len && sql.byte_at(i + 1).chr.ascii_number?
            j = i + 1
            while j < len && sql.byte_at(j).chr.ascii_number?
              j += 1
            end
            idx = sql.byte_slice(i + 1, j - (i + 1)).to_i32
            max_idx = idx if idx > max_idx
            i = j
          else
            i += 1
          end
        end

        max_idx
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
          # Unspecified OID (0): infer literal type unless forced to string.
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

      private def probe_literal_for_oid(oid : Int32) : String
        case oid
        when OID_BOOL                     then "FALSE"
        when OID_INT2, OID_INT4, OID_INT8 then "0"
        when OID_FLOAT4, OID_FLOAT8       then "0.0"
        when OID_TEXT                     then "''"
        else                                   "NULL"
        end
      end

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

      private def skip_line_comment(sql : String, start : Int32) : Int32
        len = sql.bytesize
        i = start + 2
        while i < len && sql.byte_at(i) != '\n'.ord
          i += 1
        end
        i < len ? i + 1 : len
      end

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
      getter fields : Array(FieldDescription)
      getter rows : Array(Array(String?))
      getter command_tag : String

      def initialize(
        @fields : Array(FieldDescription),
        @rows : Array(Array(String?)),
        @command_tag : String,
      )
      end

      def returns_rows? : Bool
        !@fields.empty?
      end
    end

    # Multi-fiber PostgreSQL Wire Protocol v3.0 TCP server backed by a `Querious::Session`.
    #
    # Supports:
    # - SSL negotiation (`SSLRequest` -> `'N'` plaintext fallback)
    # - `CancelRequest` query cancellation
    # - Trust (`AuthenticationOk`) and Cleartext Password (`AuthenticationCleartextPassword`) auth
    # - Simple Query (`'Q'`) and Extended Query (`'P'`, `'B'`, `'D'`, `'E'`, `'S'`, `'C'`, `'H'`)
    # - Streaming `RecordBatch` execution with deterministic immediate `#release`
    # - `psql` and driver introspection queries (`SET`, `SHOW`, `BEGIN`/`COMMIT`/`ROLLBACK`,
    #   `SELECT version()`, `SELECT current_database()`, `SELECT current_schema()`, etc.)
    class Server
      alias SessionProvider = Proc(Querious::Security::TenantContext?, Querious::Session)
      alias QueryExecutor = Proc(String, Querious::Security::TenantContext?, Querious::CancellationToken, Querious::RecordBatchStream)

      getter session : Session
      getter host : String
      getter port : Int32
      getter server_version : String
      getter? require_ssl : Bool
      getter auth_provider : Security::AuthProvider?
      getter quota_enforcer : Security::QuotaEnforcer?
      getter usage_meter : Security::UsageMeter?
      getter query_timeout : Time::Span?
      getter session_provider : SessionProvider?
      getter query_executor : QueryExecutor?

      @password : String?
      @password_validator : Proc(String, String, Bool)?
      @server : TCPServer
      @running = Atomic(Bool).new(false)
      @next_pid = Atomic(Int32).new(1000)
      @exec_ctx : Fiber::ExecutionContext
      @state_mutex = Mutex.new
      @active_sockets = Set(TCPSocket).new
      @active_cancels = {} of {Int32, Int32} => CancellationToken

      def initialize(
        @session : Session,
        @host : String = "127.0.0.1",
        port : Int32 = 0,
        @password : String? = nil,
        @password_validator : Proc(String, String, Bool)? = nil,
        @exec_ctx : Fiber::ExecutionContext = Fiber::ExecutionContext.default,
        @server_version : String = "16.0 (Querious #{Querious::VERSION})",
        @ssl_context : OpenSSL::SSL::Context::Server? = nil,
        @require_ssl : Bool = false,
        @auth_provider : Security::AuthProvider? = nil,
        @quota_enforcer : Security::QuotaEnforcer? = nil,
        @usage_meter : Security::UsageMeter? = nil,
        @query_timeout : Time::Span? = nil,
        @session_provider : SessionProvider? = nil,
        @query_executor : QueryExecutor? = nil,
      )
        @server = TCPServer.new(@host, port)
        @port = @server.local_address.port
        PgCatalog.register(@session)
      end

      def ssl_context : OpenSSL::SSL::Context::Server?
        @state_mutex.synchronize { @ssl_context }
      end

      # Hot-swaps the active TLS server context for all newly negotiated SSL
      # PostgreSQL connections without restarting the listener.
      def ssl_context=(ctx : OpenSSL::SSL::Context::Server?) : OpenSSL::SSL::Context::Server?
        @state_mutex.synchronize { @ssl_context = ctx }
      end

      def running? : Bool
        @running.get
      end

      # Starts accepting client connections in a background fiber.
      def start : Nil
        return if @running.swap(true)
        @exec_ctx.spawn do
          while @running.get
            begin
              client = @server.accept?
              break unless client
              spawn_connection(client)
            rescue IO::Error
              break
            end
          end
        end
      end

      # Stops accepting new connections and closes all active client sockets.
      def stop : Nil
        return unless @running.swap(false)
        @server.close rescue nil
        sockets = @state_mutex.synchronize do
          @active_cancels.each_value(&.cancel)
          @active_cancels.clear
          list = @active_sockets.to_a
          @active_sockets.clear
          list
        end
        sockets.each { |s| s.close rescue nil }
      end

      protected def auth_required? : Bool
        !@password.nil? || !@password_validator.nil? || !@auth_provider.nil?
      end

      protected def verify_password(user : String, supplied : String) : Bool
        if validator = @password_validator
          validator.call(user, supplied)
        elsif expected = @password
          supplied == expected
        else
          true
        end
      end

      protected def authenticate_with_provider(
        user : String,
        supplied : String,
        requested_tenant : String? = nil,
      ) : Security::TenantContext?
        if provider = @auth_provider
          provider.authenticate_password(
            user,
            supplied,
            required_role: Security::Role::Query,
            requested_tenant: requested_tenant,
          )
        else
          nil
        end
      end

      protected def session_for(tenant_ctx : Security::TenantContext?) : Session
        sess = if provider = @session_provider
                 provider.call(tenant_ctx)
               else
                 @session
               end
        PgCatalog.register(sess)
        sess
      end

      protected def next_backend_key : {Int32, Int32}
        pid = @next_pid.add(1)
        secret = Random::Secure.rand(Int32)
        {pid, secret}
      end

      protected def register_cancel(pid : Int32, secret : Int32, token : CancellationToken) : Nil
        @state_mutex.synchronize { @active_cancels[{pid, secret}] = token }
      end

      protected def unregister_cancel(pid : Int32, secret : Int32) : Nil
        @state_mutex.synchronize { @active_cancels.delete({pid, secret}) }
      end

      protected def trigger_cancel(pid : Int32, secret : Int32) : Nil
        token = @state_mutex.synchronize { @active_cancels[{pid, secret}]? }
        token.try(&.cancel)
      end

      private def spawn_connection(socket : TCPSocket) : Nil
        @state_mutex.synchronize { @active_sockets.add(socket) }
        @exec_ctx.spawn do
          begin
            Connection.new(self, socket).run
          ensure
            @state_mutex.synchronize { @active_sockets.delete(socket) }
            socket.close rescue nil
          end
        end
      end

      # Prepared statement metadata stored per client connection.
      private class PreparedStatement
        getter name : String
        getter query : String
        getter raw_param_oids : Array(Int32)
        getter described_param_oids : Array(Int32)
        getter meta_result : MetaResult?
        getter schema : Columnar::Schema?
        getter? empty_query : Bool

        def initialize(
          @name : String,
          @query : String,
          @raw_param_oids : Array(Int32),
          @described_param_oids : Array(Int32),
          @meta_result : MetaResult? = nil,
          @schema : Columnar::Schema? = nil,
          @empty_query : Bool = false,
        )
        end
      end

      # Bound portal holding either a `MetaResult` or a lazily-executed `LogicalPlan`
      # and optional open `RecordBatchStream` for paginated (`max_rows > 0`) execution.
      private class Portal
        getter name : String
        getter statement_name : String
        getter bound_query : String
        getter meta_result : MetaResult?
        getter plan : LogicalPlan?
        getter? empty_query : Bool
        getter result_formats : Array(Int16)

        property stream : RecordBatchStream?
        property task_context : TaskContext?
        property scanned_bytes : Int64 = 0_i64
        property current_batch : Columnar::RecordBatch?
        property current_row_offset : Int32 = 0
        property meta_row_offset : Int32 = 0
        property exhausted : Bool = false

        def initialize(
          @name : String,
          @statement_name : String,
          @bound_query : String,
          @meta_result : MetaResult? = nil,
          @plan : LogicalPlan? = nil,
          @empty_query : Bool = false,
          @result_formats : Array(Int16) = [] of Int16,
        )
        end

        def schema : Columnar::Schema?
          @plan.try(&.schema)
        end

        # Deterministically releases any buffered off-GC `RecordBatch` and closes
        # any open `RecordBatchStream`.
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

      # Per-TCP-connection PostgreSQL v3 protocol state machine.
      private class Connection
        @server : Server
        @raw_socket : TCPSocket
        @socket : IO
        @ssl_active : Bool = false
        @pid : Int32
        @secret_key : Int32
        @user : String = "querious"
        @database : String
        @tenant_context : Security::TenantContext? = nil
        @resolved_session : Session? = nil
        @statement_timeout : Time::Span?
        @params : Hash(String, String)
        @statements = {} of String => PreparedStatement
        @portals = {} of String => Portal
        @in_error_state = false
        @row_buf = IO::Memory.new(256)
        @cell_buf = IO::Memory.new(64)
        @out_buf = IO::Memory.new(65_536)

        def initialize(@server : Server, raw_socket : TCPSocket)
          @raw_socket = raw_socket
          @raw_socket.tcp_nodelay = true
          @raw_socket.sync = false
          @raw_socket.buffer_size = 65_536
          @socket = raw_socket
          @pid, @secret_key = @server.next_backend_key
          @database = @server.session.default_catalog_name
          @statement_timeout = @server.query_timeout
          @params = {
            "server_version"                => @server.server_version,
            "server_version_num"            => "160000",
            "server_encoding"               => "UTF8",
            "client_encoding"               => "UTF8",
            "standard_conforming_strings"   => "on",
            "DateStyle"                     => "ISO, MDY",
            "TimeZone"                      => "UTC",
            "integer_datetimes"             => "on",
            "is_superuser"                  => "off",
            "search_path"                   => "\"$user\", public",
            "transaction_isolation"         => "read committed",
            "transaction_read_only"         => "off",
            "default_transaction_read_only" => "off",
            "max_identifier_length"         => "63",
            "querious.tenant_id"            => "default",
            "querious.project_id"           => "default",
          }
          if to = @statement_timeout
            @params["statement_timeout"] = to.total_milliseconds.to_i64.to_s
          end
        end

        def tenant_id : String
          @tenant_context.try(&.tenant_id) || "default"
        end

        private def active_session : Session
          @resolved_session ||= @server.session_for(@tenant_context)
        end

        def run : Nil
          return unless perform_startup

          loop do
            msg = Wire.read_typed_message(@socket)
            break unless msg
            msg_type, payload = msg

            # After an error in Extended Query protocol, discard messages until Sync ('S').
            if @in_error_state
              case msg_type
              when 'S'
                @in_error_state = false
                Wire.write_ready_for_query(@socket, 'I')
                @socket.flush
              when 'X'
                break
              when 'Q'
                @in_error_state = false
                handle_simple_query(payload)
              end
              next
            end

            case msg_type
            when 'Q'
              handle_simple_query(payload)
            when 'P'
              handle_parse(payload)
            when 'B'
              handle_bind(payload)
            when 'D'
              handle_describe(payload)
            when 'E'
              handle_execute(payload)
            when 'S'
              Wire.write_ready_for_query(@socket, 'I')
              @socket.flush
            when 'C'
              handle_close(payload)
            when 'H'
              @socket.flush
            when 'X'
              break
            else
              send_error("Unsupported PostgreSQL frontend message #{msg_type.inspect}", "0A000")
              Wire.write_ready_for_query(@socket, 'I')
              @socket.flush
            end
          end
        rescue IO::Error
          # Client disconnected
        ensure
          release_all_portals
          @server.unregister_cancel(@pid, @secret_key)
        end

        private def perform_startup : Bool
          requested_tenant : String? = nil

          loop do
            pkt = Wire.read_startup_packet(@socket)
            return false unless pkt
            code, payload = pkt

            case code
            when SSL_REQUEST_CODE
              if ssl_ctx = @server.ssl_context
                @socket.write_byte('S'.ord.to_u8)
                @socket.flush
                begin
                  ssl = OpenSSL::SSL::Socket::Server.new(@raw_socket, ssl_ctx, sync_close: true)
                  ssl.sync = false
                  ssl.buffer_size = 65_536
                  @socket = ssl
                  @ssl_active = true
                rescue OpenSSL::SSL::Error | IO::Error
                  return false
                end
              else
                # Decline SSL cleanly so clients fall back to plaintext TCP.
                @socket.write_byte('N'.ord.to_u8)
                @socket.flush
              end
            when CANCEL_REQUEST_CODE
              if payload.size >= 8
                r = IO::Memory.new(payload, writable: false)
                target_pid = r.read_bytes(Int32, IO::ByteFormat::BigEndian)
                target_secret = r.read_bytes(Int32, IO::ByteFormat::BigEndian)
                @server.trigger_cancel(target_pid, target_secret)
              end
              return false
            when PROTOCOL_VERSION_3
              if @server.require_ssl? && !@ssl_active
                Wire.write_error_response(@socket, "SSL connection is required", "28000", "FATAL")
                @socket.flush
                return false
              end
              startup_params = Wire.parse_startup_params(payload)
              @user = startup_params["user"]? || "querious"
              if db = startup_params["database"]?
                @database = db unless db.empty?
              end
              if app = startup_params["application_name"]?
                @params["application_name"] = app
              end
              if tid = startup_params["tenant_id"]?
                requested_tenant = tid unless tid.empty?
              end
              break
            else
              Wire.write_error_response(@socket, "Unsupported protocol version: #{code}", "0A000")
              @socket.flush
              return false
            end
          end

          if @server.auth_required?
            Wire.write_auth_cleartext_password(@socket)
            @socket.flush

            pwd_msg = Wire.read_typed_message(@socket)
            return false unless pwd_msg
            msg_type, payload = pwd_msg
            unless msg_type == 'p'
              Wire.write_error_response(@socket, "Expected password message ('p')", "28P01")
              @socket.flush
              return false
            end

            supplied = Wire.read_cstring(IO::Memory.new(payload, writable: false))
            if @server.auth_provider
              begin
                if ctx = @server.authenticate_with_provider(@user, supplied, requested_tenant)
                  @tenant_context = ctx
                  @params["querious.tenant_id"] = ctx.tenant_id
                  @params["querious.project_id"] = ctx.project_id
                end
              rescue ex : Security::AuthenticationError
                Wire.write_error_response(
                  @socket,
                  ex.message || "password authentication failed for user \"#{@user}\"",
                  "28P01"
                )
                @socket.flush
                return false
              rescue ex : Security::AuthorizationError
                Wire.write_error_response(
                  @socket,
                  ex.message || "permission denied for user \"#{@user}\"",
                  "42501"
                )
                @socket.flush
                return false
              end
            else
              unless @server.verify_password(@user, supplied)
                Wire.write_error_response(
                  @socket,
                  "password authentication failed for user \"#{@user}\"",
                  "28P01"
                )
                @socket.flush
                return false
              end
            end
          end

          @resolved_session = @server.session_for(@tenant_context)

          Wire.write_auth_ok(@socket)
          @params.each do |k, v|
            Wire.write_parameter_status(@socket, k, v)
          end
          Wire.write_backend_key_data(@socket, @pid, @secret_key)
          Wire.write_ready_for_query(@socket, 'I')
          @socket.flush
          true
        end

        private def handle_simple_query(payload : Bytes) : Nil
          sql = Wire.read_cstring(IO::Memory.new(payload, writable: false))
          stmts = SqlParams.split_statements(sql)

          if stmts.empty?
            Wire.write_empty_query_response(@socket)
            Wire.write_ready_for_query(@socket, 'I')
            @socket.flush
            return
          end

          stmts.each do |stmt_sql|
            begin
              if meta = try_handle_meta_query(stmt_sql)
                write_meta_result(meta, send_row_desc: true)
              elsif PgCatalog.catalog_query?(stmt_sql)
                if @server.quota_enforcer.nil? && @server.usage_meter.nil? &&
                   (fast_meta = PgCatalog.try_fast_catalog_query(stmt_sql, active_session))
                  write_meta_result(fast_meta, send_row_desc: true)
                else
                  norm_sql = PgCatalog.normalize_pg_sql(stmt_sql)
                  plan = active_session.sql(norm_sql).build
                  rows_sent = stream_plan_to_socket(plan, send_row_desc: true)
                  Wire.write_command_complete(@socket, "SELECT #{rows_sent}")
                end
              elsif executor = @server.query_executor
                rows_sent = stream_executor_to_socket(executor, stmt_sql)
                Wire.write_command_complete(@socket, "SELECT #{rows_sent}")
              else
                plan = active_session.sql(stmt_sql).build
                rows_sent = stream_plan_to_socket(plan, send_row_desc: true)
                Wire.write_command_complete(@socket, "SELECT #{rows_sent}")
              end
            rescue ex
              send_exception_error(ex)
              break
            end
          end

          Wire.write_ready_for_query(@socket, 'I')
          @socket.flush
        end

        private def handle_parse(payload : Bytes) : Nil
          reader = IO::Memory.new(payload, writable: false)
          stmt_name = Wire.read_cstring(reader)
          raw_query = Wire.read_cstring(reader)
          num_params = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
          if num_params < 0 || num_params * 4 > payload.size - reader.pos
            raise Error.new("Invalid Parse parameter count: #{num_params}")
          end
          client_oids = Array(Int32).new(num_params) do
            reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
          end

          trimmed = raw_query.strip.rstrip(';').strip
          if trimmed.empty?
            @statements[stmt_name] = PreparedStatement.new(
              stmt_name, trimmed, client_oids, client_oids, empty_query: true
            )
            Wire.write_parse_complete(@socket)
            return
          end

          max_idx = SqlParams.max_param_index(trimmed)
          param_count = Math.max(num_params, max_idx)
          raw_oids = Array(Int32).new(param_count) { |i| i < client_oids.size ? client_oids[i] : OID_UNKNOWN }
          described_oids = Array(Int32).new(param_count) do |i|
            oid = raw_oids[i]
            oid == OID_UNKNOWN ? OID_TEXT : oid
          end

          if param_count == 0 && (meta = try_handle_meta_query(trimmed, mutate: false))
            @statements[stmt_name] = PreparedStatement.new(
              stmt_name, trimmed, raw_oids, described_oids, meta_result: meta
            )
            Wire.write_parse_complete(@socket)
            return
          end

          # Validate SQL and extract output schema eagerly during Parse.
          probe_sql = param_count > 0 ? SqlParams.substitute_probe(trimmed, raw_oids) : trimmed
          if meta = try_handle_meta_query(probe_sql, mutate: false)
            @statements[stmt_name] = PreparedStatement.new(
              stmt_name, trimmed, raw_oids, described_oids, meta_result: meta
            )
          else
            eff_probe = PgCatalog.catalog_query?(probe_sql) ? PgCatalog.normalize_pg_sql(probe_sql) : probe_sql
            probe_plan = active_session.sql(eff_probe).build
            @statements[stmt_name] = PreparedStatement.new(
              stmt_name, trimmed, raw_oids, described_oids, schema: probe_plan.schema
            )
          end

          Wire.write_parse_complete(@socket)
        rescue ex
          handle_extended_error(ex)
        end

        private def handle_bind(payload : Bytes) : Nil
          reader = IO::Memory.new(payload, writable: false)
          portal_name = Wire.read_cstring(reader)
          stmt_name = Wire.read_cstring(reader)

          stmt = @statements[stmt_name]? ||
                 raise Error.new("Prepared statement #{stmt_name.inspect} does not exist")

          num_fmt_codes = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
          if num_fmt_codes < 0 || num_fmt_codes * 2 > payload.size - reader.pos
            raise Error.new("Invalid Bind parameter format count: #{num_fmt_codes}")
          end
          param_formats = Array(Int16).new(num_fmt_codes) do
            reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          end

          num_param_vals = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
          if num_param_vals < 0 || num_param_vals * 4 > payload.size - reader.pos
            raise Error.new("Invalid Bind parameter value count: #{num_param_vals}")
          end
          param_values = Array(String?).new(num_param_vals) do |idx|
            val_len = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)
            if val_len < 0
              nil
            else
              if val_len > payload.size - reader.pos
                raise IO::EOFError.new("Bind parameter length #{val_len} exceeds remaining payload (#{payload.size - reader.pos})")
              end
              raw = Bytes.new(val_len)
              reader.read_fully(raw) if val_len > 0
              fmt = if param_formats.empty?
                      0_i16
                    elsif param_formats.size == 1
                      param_formats[0]
                    elsif idx < param_formats.size
                      param_formats[idx]
                    else
                      0_i16
                    end
              oid = idx < stmt.raw_param_oids.size ? stmt.raw_param_oids[idx] : OID_UNKNOWN
              decode_param_value(raw, fmt, oid)
            end
          end

          # Read result column format codes (0 = text, 1 = binary) and honor them during Describe/Execute
          num_res_fmts = reader.read_bytes(Int16, IO::ByteFormat::BigEndian).to_i32
          if num_res_fmts < 0 || num_res_fmts * 2 > payload.size - reader.pos
            raise Error.new("Invalid Bind result format count: #{num_res_fmts}")
          end
          result_formats = Array(Int16).new(num_res_fmts) do
            reader.read_bytes(Int16, IO::ByteFormat::BigEndian)
          end

          # Release any previous portal bound under the same name
          if prev = @portals.delete(portal_name)
            prev.release
          end

          if stmt.empty_query?
            @portals[portal_name] = Portal.new(portal_name, stmt_name, "", empty_query: true, result_formats: result_formats)
            Wire.write_bind_complete(@socket)
            return
          end

          bound_sql = if stmt.raw_param_oids.empty? && param_values.empty?
                        stmt.query
                      else
                        SqlParams.substitute(stmt.query, param_values, stmt.raw_param_oids)
                      end

          if meta = try_handle_meta_query(bound_sql, mutate: false)
            @portals[portal_name] = Portal.new(portal_name, stmt_name, bound_sql, meta_result: meta, result_formats: result_formats)
            Wire.write_bind_complete(@socket)
            return
          end

          plan = begin
            eff_bound = PgCatalog.catalog_query?(bound_sql) ? PgCatalog.normalize_pg_sql(bound_sql) : bound_sql
            active_session.sql(eff_bound).build
          rescue ex : TypeError
            # If unspecified (0) OIDs caused a numeric inference mismatch against a string
            # column (e.g. code = $1 with "123"), retry quoting unspecified params as strings.
            if !param_values.empty? && stmt.raw_param_oids.any? { |o| o == OID_UNKNOWN }
              fallback_sql = SqlParams.substitute(
                stmt.query, param_values, stmt.raw_param_oids, force_strings_for_unknown: true
              )
              bound_sql = fallback_sql
              active_session.sql(fallback_sql).build
            else
              raise ex
            end
          end

          @portals[portal_name] = Portal.new(portal_name, stmt_name, bound_sql, plan: plan, result_formats: result_formats)
          Wire.write_bind_complete(@socket)
        rescue ex
          handle_extended_error(ex)
        end

        private def handle_describe(payload : Bytes) : Nil
          reader = IO::Memory.new(payload, writable: false)
          kind_byte = reader.read_byte || raise Error.new("Empty Describe message")
          target_name = Wire.read_cstring(reader)

          case kind_byte.chr
          when 'S'
            stmt = @statements[target_name]? ||
                   raise Error.new("Prepared statement #{target_name.inspect} does not exist")
            Wire.write_parameter_description(@socket, stmt.described_param_oids)
            if stmt.empty_query?
              Wire.write_no_data(@socket)
            elsif meta = stmt.meta_result
              if meta.returns_rows?
                Wire.write_row_description(@socket, meta.fields)
              else
                Wire.write_no_data(@socket)
              end
            elsif schema = stmt.schema
              Wire.write_row_description(@socket, schema)
            else
              Wire.write_no_data(@socket)
            end
          when 'P'
            portal = @portals[target_name]? ||
                     raise Error.new("Portal #{target_name.inspect} does not exist")
            if portal.empty_query?
              Wire.write_no_data(@socket)
            elsif meta = portal.meta_result
              if meta.returns_rows?
                formatted_fields = meta.fields.map_with_index do |f, idx|
                  FieldDescription.new(
                    name: f.name,
                    type_oid: f.type_oid,
                    attr_num: f.attr_num,
                    table_oid: f.table_oid,
                    type_size: f.type_size,
                    type_modifier: f.type_modifier,
                    format_code: Wire.resolve_format_code(portal.result_formats, idx),
                  )
                end
                Wire.write_row_description(@socket, formatted_fields)
              else
                Wire.write_no_data(@socket)
              end
            elsif schema = portal.schema
              Wire.write_row_description(@socket, schema, portal.result_formats)
            else
              Wire.write_no_data(@socket)
            end
          else
            raise Error.new("Invalid Describe target type: #{kind_byte.chr.inspect}")
          end
        rescue ex
          handle_extended_error(ex)
        end

        private def handle_execute(payload : Bytes) : Nil
          reader = IO::Memory.new(payload, writable: false)
          portal_name = Wire.read_cstring(reader)
          max_rows = reader.read_bytes(Int32, IO::ByteFormat::BigEndian)

          portal = @portals[portal_name]? ||
                   raise Error.new("Portal #{portal_name.inspect} does not exist")

          if portal.empty_query?
            Wire.write_empty_query_response(@socket)
            return
          end

          if portal.meta_result
            # Re-evaluate meta query with mutations enabled (e.g. SET / DEALLOCATE)
            meta = try_handle_meta_query(portal.bound_query, mutate: true) || portal.meta_result.not_nil!
            execute_meta_portal(portal, meta, max_rows)
            return
          end

          plan = portal.plan || raise Error.new("Portal #{portal_name.inspect} has no executable plan")
          execute_plan_portal(portal, plan, max_rows)
        rescue ex
          handle_extended_error(ex)
        end

        private def execute_meta_portal(portal : Portal, meta : MetaResult, max_rows : Int32) : Nil
          unless meta.returns_rows?
            portal.exhausted = true
            Wire.write_command_complete(@socket, meta.command_tag)
            return
          end

          sent = 0_i64
          total = meta.rows.size
          while portal.meta_row_offset < total
            break if max_rows > 0 && sent >= max_rows
            Wire.write_data_row_strings(@socket, meta.rows[portal.meta_row_offset])
            portal.meta_row_offset += 1
            sent += 1
          end

          if portal.meta_row_offset < total
            Wire.write_portal_suspended(@socket)
          else
            portal.exhausted = true
            tag = meta.command_tag.starts_with?("SELECT") ? "SELECT #{sent}" : meta.command_tag
            Wire.write_command_complete(@socket, tag)
          end
        end

        private def execute_plan_portal(portal : Portal, plan : LogicalPlan, max_rows : Int32) : Nil
          if portal.exhausted
            Wire.write_command_complete(@socket, "SELECT 0")
            return
          end

          permit = @server.quota_enforcer.try(&.acquire_query_slot!(tenant_id))
          cancel = CancellationToken.new(@statement_timeout)
          @server.register_cancel(@pid, @secret_key, cancel)
          begin
            if max_rows <= 0
              rows_sent = 0_i64
              if batch = portal.current_batch
                portal.current_batch = nil
                begin
                  rows_sent += emit_batch_rows(batch, portal.current_row_offset, Int32::MAX, portal.result_formats)
                ensure
                  batch.release
                end
                portal.current_row_offset = 0
              end

              stream = portal.stream
              unless stream
                if (executor = @server.query_executor) && !PgCatalog.catalog_query?(portal.bound_query)
                  stream = executor.call(portal.bound_query, @tenant_context, cancel)
                else
                  stream, ctx = execute_local_plan_stream(plan, cancel)
                  portal.task_context = ctx
                end
              end
              portal.stream = nil
              stream.each_batch do |batch|
                begin
                  cancel.check!
                  portal.scanned_bytes += estimate_batch_bytes(batch)
                  enforce_pg_query_budgets!(portal.task_context, portal.scanned_bytes)
                  rows_sent += emit_batch_rows(batch, 0, Int32::MAX, portal.result_formats)
                ensure
                  batch.release
                end
              end
              portal.exhausted = true
              enforce_pg_query_budgets!(portal.task_context, portal.scanned_bytes)
              effective_scan = (ctx = portal.task_context) ? Math.max(ctx.scanned_bytes, portal.scanned_bytes) : portal.scanned_bytes
              @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scan))
              Wire.write_command_complete(@socket, "SELECT #{rows_sent}")
            else
              stream = portal.stream
              unless stream
                if (executor = @server.query_executor) && !PgCatalog.catalog_query?(portal.bound_query)
                  stream = executor.call(portal.bound_query, @tenant_context, cancel)
                else
                  stream, ctx = execute_local_plan_stream(plan, cancel)
                  portal.task_context = ctx
                end
                portal.stream = stream
              end

              sent = 0_i64
              while sent < max_rows
                cancel.check!
                batch = portal.current_batch
                unless batch
                  batch = next_batch_from_stream(stream)
                  unless batch
                    portal.exhausted = true
                    portal.release
                    break
                  end
                  portal.scanned_bytes += estimate_batch_bytes(batch)
                  begin
                    enforce_pg_query_budgets!(portal.task_context, portal.scanned_bytes)
                  rescue ex
                    batch.release
                    raise ex
                  end
                  portal.current_batch = batch
                  portal.current_row_offset = 0
                end

                remaining = (max_rows - sent).to_i32
                batch_rows = batch.row_count
                emitted = emit_batch_rows(batch, portal.current_row_offset, remaining, portal.result_formats)
                sent += emitted
                portal.current_row_offset += emitted

                if portal.current_row_offset >= batch_rows
                  portal.current_batch = nil
                  portal.current_row_offset = 0
                  batch.release
                end
              end

              if portal.exhausted
                enforce_pg_query_budgets!(portal.task_context, portal.scanned_bytes)
                effective_scan = (ctx = portal.task_context) ? Math.max(ctx.scanned_bytes, portal.scanned_bytes) : portal.scanned_bytes
                @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scan))
                Wire.write_command_complete(@socket, "SELECT #{sent}")
              else
                Wire.write_portal_suspended(@socket)
              end
            end
          rescue ex
            portal.release
            raise ex
          ensure
            @server.unregister_cancel(@pid, @secret_key)
            permit.try(&.release)
          end
        end

        private def next_batch_from_stream(stream : RecordBatchStream) : Columnar::RecordBatch?
          loop do
            msg = stream.next_message
            case msg
            when Columnar::RecordBatch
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

        private def handle_close(payload : Bytes) : Nil
          reader = IO::Memory.new(payload, writable: false)
          kind_byte = reader.read_byte || raise Error.new("Empty Close message")
          name = Wire.read_cstring(reader)

          case kind_byte.chr
          when 'S'
            @statements.delete(name)
          when 'P'
            if p = @portals.delete(name)
              p.release
            end
          else
            raise Error.new("Invalid Close target type: #{kind_byte.chr.inspect}")
          end

          Wire.write_close_complete(@socket)
        rescue ex
          handle_extended_error(ex)
        end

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

        private def execute_local_plan_stream(plan : LogicalPlan, cancel : CancellationToken) : {RecordBatchStream, TaskContext}
          sess = active_session
          phys = sess.create_physical_plan(plan)
          if phys.output_partitions > 1
            phys = Physical::CoalescePartitionsExec.new(phys)
          end
          ctx = build_task_context(sess, cancel)
          {phys.execute(0, ctx), ctx}
        end

        private def estimate_batch_bytes(batch : Columnar::RecordBatch) : Int64
          batch.row_count.to_i64 * Math.max(batch.schema.size, 1).to_i64 * 8_i64
        end

        private def enforce_pg_query_budgets!(ctx : TaskContext?, scanned_bytes : Int64) : Nil
          ctx.try(&.check_memory_limit!)
          if qe = @server.quota_enforcer
            effective_scan = ctx ? Math.max(ctx.scanned_bytes, scanned_bytes) : scanned_bytes
            query_mem = (ctx && ctx.memory_limit_bytes) ? ctx.memory_pool.used_bytes : 0_i64
            qe.enforce_query_budgets!(tenant_id, memory_bytes: query_mem, scan_bytes: effective_scan)
          end
        end

        private def stream_executor_to_socket(executor : Server::QueryExecutor, sql : String) : Int64
          permit = @server.quota_enforcer.try(&.acquire_query_slot!(tenant_id))
          cancel = CancellationToken.new(@statement_timeout)
          @server.register_cancel(@pid, @secret_key, cancel)
          rows_sent = 0_i64
          scanned_bytes = 0_i64
          stream : RecordBatchStream? = nil
          first_batch : Columnar::RecordBatch? = nil
          begin
            exec_stream = executor.call(sql, @tenant_context, cancel)
            stream = exec_stream
            first_batch = next_batch_from_stream(exec_stream)
            if fb = first_batch
              cancel.check!
              scanned_bytes += estimate_batch_bytes(fb)
              enforce_pg_query_budgets!(nil, scanned_bytes)
            end
            Wire.write_row_description(@socket, exec_stream.schema)
            if fb = first_batch
              first_batch = nil
              begin
                rows_sent += emit_batch_rows(fb, 0, Int32::MAX)
              ensure
                fb.release
              end
            end
            exec_stream.each_batch do |batch|
              begin
                cancel.check!
                scanned_bytes += estimate_batch_bytes(batch)
                enforce_pg_query_budgets!(nil, scanned_bytes)
                rows_sent += emit_batch_rows(batch, 0, Int32::MAX)
              ensure
                batch.release
              end
            end
            enforce_pg_query_budgets!(nil, scanned_bytes)
            @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: scanned_bytes))
          ensure
            first_batch.try(&.release)
            stream.try(&.close)
            @server.unregister_cancel(@pid, @secret_key)
            permit.try(&.release)
          end
          rows_sent
        end

        private def stream_plan_to_socket(plan : LogicalPlan, send_row_desc : Bool = false) : Int64
          permit = @server.quota_enforcer.try(&.acquire_query_slot!(tenant_id))
          cancel = CancellationToken.new(@statement_timeout)
          @server.register_cancel(@pid, @secret_key, cancel)
          rows_sent = 0_i64
          scanned_bytes = 0_i64
          stream : RecordBatchStream? = nil
          first_batch : Columnar::RecordBatch? = nil
          begin
            exec_stream, ctx = execute_local_plan_stream(plan, cancel)
            stream = exec_stream
            first_batch = next_batch_from_stream(exec_stream)
            if fb = first_batch
              cancel.check!
              scanned_bytes += estimate_batch_bytes(fb)
              enforce_pg_query_budgets!(ctx, scanned_bytes)
            end
            Wire.write_row_description(@socket, plan.schema) if send_row_desc
            if fb = first_batch
              first_batch = nil
              begin
                rows_sent += emit_batch_rows(fb, 0, Int32::MAX)
              ensure
                fb.release
              end
            end
            exec_stream.each_batch do |batch|
              begin
                cancel.check!
                scanned_bytes += estimate_batch_bytes(batch)
                enforce_pg_query_budgets!(ctx, scanned_bytes)
                rows_sent += emit_batch_rows(batch, 0, Int32::MAX)
              ensure
                batch.release
              end
            end
            enforce_pg_query_budgets!(ctx, scanned_bytes)
            effective_scan = Math.max(ctx.scanned_bytes, scanned_bytes)
            @server.usage_meter.try(&.record_query(tenant_id, queried_bytes: effective_scan))
          ensure
            first_batch.try(&.release)
            stream.try(&.close)
            @server.unregister_cancel(@pid, @secret_key)
            permit.try(&.release)
          end
          rows_sent
        end

        # Streams up to `limit` logical rows from `batch` starting at `start_offset`.
        private def emit_batch_rows(
          batch : Columnar::RecordBatch,
          start_offset : Int32,
          limit : Int32,
          result_formats : Array(Int16)? = nil,
        ) : Int32
          Wire.write_batch_data_rows(@socket, batch, start_offset, limit, @out_buf, @cell_buf, result_formats)
        end

        private def write_meta_result(meta : MetaResult, send_row_desc : Bool) : Nil
          @out_buf.clear
          if meta.returns_rows?
            if send_row_desc
              Wire.write_row_description(@out_buf, meta.fields)
            end
            meta.rows.each do |row|
              msg_start = @out_buf.pos
              hdr = uninitialized UInt8[7]
              hdr[0] = 'D'.ord.to_u8
              hdr[1] = 0_u8
              hdr[2] = 0_u8
              hdr[3] = 0_u8
              hdr[4] = 0_u8
              IO::ByteFormat::BigEndian.encode(row.size.to_i16, hdr.to_slice[5, 2])
              @out_buf.write(hdr.to_slice)
              row.each do |val|
                if val.nil?
                  @out_buf.write(Wire::NULL_CELL_BYTES.to_slice)
                else
                  slice = val.to_slice
                  lb = uninitialized UInt8[4]
                  IO::ByteFormat::BigEndian.encode(slice.size.to_i32, lb.to_slice)
                  @out_buf.write(lb.to_slice)
                  @out_buf.write(slice) unless slice.empty?
                end
              end
              msg_len = (@out_buf.pos - msg_start - 1).to_i32
              IO::ByteFormat::BigEndian.encode(msg_len, Slice.new(@out_buf.buffer + msg_start + 1, 4))
            end
          end
          Wire.write_command_complete(@out_buf, meta.command_tag)
          @socket.write(@out_buf.to_slice)
          @out_buf.clear
        end

        # Recognizes common `psql` and PostgreSQL driver introspection/session commands.
        private def try_handle_meta_query(sql : String, mutate : Bool = true) : MetaResult?
          trimmed = sql.strip.rstrip(';').strip
          return nil if trimmed.empty?

          # Fast reject normal SELECT ... FROM ... queries without allocating `trimmed.upcase`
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

          # Transaction control commands (no-op in analytical engine)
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

          # SET <param> [= | TO] <value> / SET TIME ZONE <value> / SET NAMES <value>
          if up.starts_with?("SET ")
            if mutate
              if m = /\ASET\s+(?:SESSION\s+|LOCAL\s+)?TIME\s+ZONE\s+(.+)\z/i.match(trimmed)
                val = strip_sql_quotes(m[1].strip)
                val = "UTC" if val.upcase == "DEFAULT" || val.upcase == "LOCAL"
                set_session_param("TimeZone", val)
              elsif m = /\ASET\s+NAMES\s+(.+)\z/i.match(trimmed)
                set_session_param("client_encoding", strip_sql_quotes(m[1].strip))
              elsif m = /\ASET\s+(?:SESSION\s+|LOCAL\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*(?:=|TO)\s*(.+)\z/i.match(trimmed)
                set_session_param(m[1], strip_sql_quotes(m[2].strip))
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
                @statements.clear
              else
                @statements.delete(target.strip('"'))
              end
            end
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "DEALLOCATE")
          end

          if up.starts_with?("DISCARD ")
            if mutate
              @statements.clear
              release_all_portals
            end
            return MetaResult.new([] of FieldDescription, [] of Array(String?), "DISCARD")
          end

          # SHOW TIME ZONE / SHOW TRANSACTION ISOLATION LEVEL / SHOW <param> / SHOW ALL
          if /\ASHOW\s+TIME\s+ZONE\z/i.matches?(trimmed)
            val = lookup_session_param("TimeZone")
            return MetaResult.new(
              [FieldDescription.new("TimeZone", OID_TEXT, 1_i16)],
              [[val.as(String?)]],
              "SHOW"
            )
          end

          if /\ASHOW\s+TRANSACTION\s+ISOLATION\s+LEVEL\z/i.matches?(trimmed)
            val = lookup_session_param("transaction_isolation")
            return MetaResult.new(
              [FieldDescription.new("transaction_isolation", OID_TEXT, 1_i16)],
              [[val.as(String?)]],
              "SHOW"
            )
          end

          if m = /\ASHOW\s+([A-Za-z_][A-Za-z0-9_.]*)\z/i.match(trimmed)
            param = m[1]
            if param.upcase == "ALL"
              fields = [
                FieldDescription.new("name", OID_TEXT, 1_i16),
                FieldDescription.new("setting", OID_TEXT, 2_i16),
              ]
              rows = @params.keys.sort!.map { |k| [k.as(String?), @params[k].as(String?)] }
              return MetaResult.new(fields, rows, "SHOW")
            else
              val = lookup_session_param(param)
              fields = [FieldDescription.new(param.downcase, OID_TEXT, 1_i16)]
              return MetaResult.new(fields, [[val.as(String?)]], "SHOW")
            end
          end

          # Simple FROM-less SELECT introspection queries used by psql, Grafana & PG drivers
          if up.starts_with?("SELECT ") && !/\bFROM\b/i.matches?(trimmed)
            if m = /\ASELECT\s+version\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "version"
              ver = "PostgreSQL #{@server.server_version}"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[ver.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+current_database\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "current_database"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[@database.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+current_schema\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "current_schema"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[active_session.default_schema_name.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+current_schemas\s*\(\s*(true|false)\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              include_implicit = m[1].downcase == "true"
              col = m[2]? || "current_schemas"
              val = include_implicit ? "{pg_catalog,#{active_session.default_schema_name}}" : "{#{active_session.default_schema_name}}"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[val.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+(?:current_user|session_user|user)(?:\s*\(\s*\))?(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "current_user"
              return MetaResult.new(
                [FieldDescription.new(col, OID_TEXT, 1_i16)],
                [[@user.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+pg_backend_pid\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "pg_backend_pid"
              return MetaResult.new(
                [FieldDescription.new(col, OID_INT4, 1_i16)],
                [[@pid.to_s.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+pg_is_in_recovery\s*\(\s*\)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[1]? || "pg_is_in_recovery"
              return MetaResult.new(
                [FieldDescription.new(col, OID_BOOL, 1_i16)],
                [["f".as(String?)]],
                "SELECT 1"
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
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+(?:pg_catalog\.)?current_setting\s*\(\s*'([^']+)'(?:\s*,\s*(?:true|false))?\s*\)(?:\s*::\s*([A-Za-z0-9_]+))?(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[3]? || "current_setting"
              val = lookup_session_param(m[1])
              cast_type = m[2]?.try(&.downcase)
              oid = case cast_type
                    when "int", "int4", "integer" then OID_INT4
                    when "bigint", "int8"         then OID_INT8
                    else                               OID_TEXT
                    end
              return MetaResult.new(
                [FieldDescription.new(col, oid, 1_i16)],
                [[val.as(String?)]],
                "SELECT 1"
              )
            end

            if m = /\ASELECT\s+(\d+)(?:\s+AS\s+"?([A-Za-z_][A-Za-z0-9_]*)"?)?\z/i.match(trimmed)
              col = m[2]? || "?column?"
              return MetaResult.new(
                [FieldDescription.new(col, OID_INT4, 1_i16)],
                [[m[1].as(String?)]],
                "SELECT 1"
              )
            end
          end

          nil
        end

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

        @[AlwaysInline]
        private def ascii_ident_byte?(b : UInt8) : Bool
          (b >= 'a'.ord.to_u8 && b <= 'z'.ord.to_u8) ||
            (b >= 'A'.ord.to_u8 && b <= 'Z'.ord.to_u8) ||
            (b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8) ||
            b == '_'.ord.to_u8
        end

        private def strip_sql_quotes(val : String) : String
          if val.size >= 2 && ((val.starts_with?('\'') && val.ends_with?('\'')) || (val.starts_with?('"') && val.ends_with?('"')))
            val[1..-2]
          else
            val
          end
        end

        private def lookup_session_param(name : String) : String
          low = name.downcase
          @params.each do |k, v|
            return v if k.downcase == low
          end
          ""
        end

        private def set_session_param(name : String, value : String) : Nil
          low = name.downcase
          if low == "statement_timeout"
            if parsed = parse_pg_timeout(value)
              server_max = @server.query_timeout
              @statement_timeout = (server_max && parsed > server_max) ? server_max : parsed
            end
          end
          @params.each_key do |k|
            if k.downcase == low
              @params[k] = value
              return
            end
          end
          @params[low] = value
        end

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

        private def decode_param_value(raw : Bytes, format_code : Int16, oid : Int32) : String
          return String.new(raw) if format_code == 0_i16

          # Binary format decoding for common PostgreSQL types
          case oid
          when OID_BOOL
            raw.size >= 1 && raw[0] != 0_u8 ? "true" : "false"
          when OID_INT2
            IO::ByteFormat::BigEndian.decode(Int16, raw).to_s
          when OID_INT4
            IO::ByteFormat::BigEndian.decode(Int32, raw).to_s
          when OID_INT8
            IO::ByteFormat::BigEndian.decode(Int64, raw).to_s
          when OID_FLOAT4
            IO::ByteFormat::BigEndian.decode(Float32, raw).to_s
          when OID_FLOAT8
            IO::ByteFormat::BigEndian.decode(Float64, raw).to_s
          else
            String.new(raw)
          end
        end

        private def handle_extended_error(ex : Exception) : Nil
          @in_error_state = true
          send_exception_error(ex)
        end

        private def send_exception_error(ex : Exception) : Nil
          sqlstate = case ex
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
                     when SQL::ParseError
                       "42601"
                     when SchemaError
                       (ex.message || "").includes?("Table ") ? "42P01" : "42000"
                     else
                       "42000"
                     end
          send_error(ex.message || ex.class.name, sqlstate)
        end

        private def send_error(message : String, sqlstate : String) : Nil
          Wire.write_error_response(@socket, message, sqlstate)
        end

        private def release_all_portals : Nil
          @portals.each_value(&.release)
          @portals.clear
        end
      end
    end

    # Lightweight PostgreSQL Wire Protocol v3.0 TCP client for testing and Crystal consumers.
    class WireClient
      getter server_params : Hash(String, String)
      getter backend_pid : Int32 = 0
      getter backend_secret_key : Int32 = 0
      getter? ssl_rejected : Bool = false
      getter? ssl_active : Bool = false
      getter last_fields : Array(FieldDescription)
      getter last_command_tag : String = ""
      getter last_param_oids : Array(Int32)
      getter ready_status : Char = 'I'

      @raw_socket : TCPSocket
      @socket : IO
      @read_buf = Bytes.new(8192)

      def self.connect(
        host : String,
        port : Int32,
        user : String = "querious",
        database : String = "querious",
        password : String? = nil,
        ssl_negotiate : Bool = true,
        application_name : String = "querious-client",
        ssl_context : OpenSSL::SSL::Context::Client? = nil,
        tenant_id : String? = nil,
      ) : WireClient
        socket = TCPSocket.new(host, port)
        begin
          new(socket, user, database, password, ssl_negotiate, application_name, ssl_context, tenant_id)
        rescue ex
          socket.close rescue nil
          raise ex
        end
      end

      def initialize(
        raw_socket : TCPSocket,
        user : String = "querious",
        database : String = "querious",
        password : String? = nil,
        ssl_negotiate : Bool = true,
        application_name : String = "querious-client",
        ssl_context : OpenSSL::SSL::Context::Client? = nil,
        tenant_id : String? = nil,
      )
        @raw_socket = raw_socket
        @raw_socket.tcp_nodelay = true
        @raw_socket.sync = false
        @raw_socket.buffer_size = 65_536
        @socket = raw_socket
        @server_params = {} of String => String
        @last_fields = [] of FieldDescription
        @last_param_oids = [] of Int32

        if ssl_negotiate
          @socket.write_bytes(8_i32, IO::ByteFormat::BigEndian)
          @socket.write_bytes(SSL_REQUEST_CODE, IO::ByteFormat::BigEndian)
          @socket.flush
          reply = @socket.read_byte || raise IO::EOFError.new("Server closed connection during SSLRequest")
          if reply == 'N'.ord.to_u8
            @ssl_rejected = true
          elsif reply == 'S'.ord.to_u8
            ctx = ssl_context || OpenSSL::SSL::Context::Client.new
            ssl = OpenSSL::SSL::Socket::Client.new(@raw_socket, ctx, sync_close: true)
            ssl.sync = false
            ssl.buffer_size = 65_536
            @socket = ssl
            @ssl_active = true
          else
            raise Error.new("Unexpected SSLRequest reply byte: #{reply.chr.inspect}")
          end
        end

        # Send StartupMessage (protocol v3.0)
        body = IO::Memory.new
        body.write_bytes(PROTOCOL_VERSION_3, IO::ByteFormat::BigEndian)
        Wire.write_cstring(body, "user")
        Wire.write_cstring(body, user)
        Wire.write_cstring(body, "database")
        Wire.write_cstring(body, database)
        Wire.write_cstring(body, "application_name")
        Wire.write_cstring(body, application_name)
        if tid = tenant_id
          Wire.write_cstring(body, "tenant_id")
          Wire.write_cstring(body, tid)
        end
        body.write_byte(0_u8)

        slice = body.to_slice
        @socket.write_bytes((slice.size + 4).to_i32, IO::ByteFormat::BigEndian)
        @socket.write(slice)
        @socket.flush

        # Consume startup handshake until ReadyForQuery ('Z')
        loop do
          msg = Wire.read_typed_message(@socket) || raise IO::EOFError.new("Server closed during startup")
          msg_type, payload = msg
          case msg_type
          when 'R'
            auth_code = IO::ByteFormat::BigEndian.decode(Int32, payload[0, 4])
            case auth_code
            when AUTH_OK
              # authenticated
            when AUTH_CLEARTEXT_PASSWORD
              Wire.write_message(@socket, 'p') do |buf|
                Wire.write_cstring(buf, password || "")
              end
              @socket.flush
            else
              raise Error.new("Unsupported PostgreSQL authentication code: #{auth_code}")
            end
          when 'S'
            r = IO::Memory.new(payload, writable: false)
            k = Wire.read_cstring(r)
            v = Wire.read_cstring(r)
            @server_params[k] = v
          when 'K'
            r = IO::Memory.new(payload, writable: false)
            @backend_pid = r.read_bytes(Int32, IO::ByteFormat::BigEndian)
            @backend_secret_key = r.read_bytes(Int32, IO::ByteFormat::BigEndian)
          when 'E'
            raise Wire.parse_error_response(payload)
          when 'Z'
            @ready_status = payload.empty? ? 'I' : payload[0].chr
            break
          end
        end
      end

      # Executes a Simple Query (`'Q'`) and returns `{column_names, rows}`.
      def simple_query(sql : String) : {Array(String), Array(Array(String?))}
        sql_bytes = sql.to_slice
        hdr = uninitialized UInt8[5]
        hdr[0] = 'Q'.ord.to_u8
        IO::ByteFormat::BigEndian.encode((sql_bytes.size + 5).to_i32, hdr.to_slice[1, 4])
        @socket.write(hdr.to_slice)
        @socket.write(sql_bytes)
        @socket.write_byte(0_u8)
        @socket.flush
        collect_until_ready
      end

      # Executes a full Extended Query cycle (`Parse` -> `Bind` -> `Describe` -> `Execute`
      # -> optional `Close` -> `Sync`) and returns `{column_names, rows}`.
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
        send_parse(statement_name, sql, param_oids)
        send_bind(portal_name, statement_name, params)
        send_describe(describe_target, describe_target == 'S' ? statement_name : portal_name)
        send_execute(portal_name, max_rows)
        if close_after
          send_close('P', portal_name)
          send_close('S', statement_name)
        end
        send_sync
        @socket.flush
        collect_until_ready
      end

      def send_parse(
        statement_name : String,
        sql : String,
        param_oids : Array(Int32) = [] of Int32,
      ) : Nil
        Wire.write_message(@socket, 'P') do |buf|
          Wire.write_cstring(buf, statement_name)
          Wire.write_cstring(buf, sql)
          buf.write_bytes(param_oids.size.to_i16, IO::ByteFormat::BigEndian)
          param_oids.each { |oid| buf.write_bytes(oid, IO::ByteFormat::BigEndian) }
        end
      end

      def send_bind(
        portal_name : String,
        statement_name : String,
        params : Array(String?),
        param_formats : Array(Int16) = [] of Int16,
        result_formats : Array(Int16) = [] of Int16,
      ) : Nil
        Wire.write_message(@socket, 'B') do |buf|
          Wire.write_cstring(buf, portal_name)
          Wire.write_cstring(buf, statement_name)
          buf.write_bytes(param_formats.size.to_i16, IO::ByteFormat::BigEndian)
          param_formats.each { |f| buf.write_bytes(f, IO::ByteFormat::BigEndian) }
          buf.write_bytes(params.size.to_i16, IO::ByteFormat::BigEndian)
          params.each do |val|
            if val.nil?
              buf.write_bytes(-1_i32, IO::ByteFormat::BigEndian)
            else
              slice = val.to_slice
              buf.write_bytes(slice.size.to_i32, IO::ByteFormat::BigEndian)
              buf.write(slice)
            end
          end
          buf.write_bytes(result_formats.size.to_i16, IO::ByteFormat::BigEndian)
          result_formats.each { |f| buf.write_bytes(f, IO::ByteFormat::BigEndian) }
        end
      end

      def send_describe(target_type : Char, name : String) : Nil
        Wire.write_message(@socket, 'D') do |buf|
          buf.write_byte(target_type.ord.to_u8)
          Wire.write_cstring(buf, name)
        end
      end

      def send_execute(portal_name : String, max_rows : Int32 = 0) : Nil
        Wire.write_message(@socket, 'E') do |buf|
          Wire.write_cstring(buf, portal_name)
          buf.write_bytes(max_rows, IO::ByteFormat::BigEndian)
        end
      end

      def send_close(target_type : Char, name : String) : Nil
        Wire.write_message(@socket, 'C') do |buf|
          buf.write_byte(target_type.ord.to_u8)
          Wire.write_cstring(buf, name)
        end
      end

      def send_flush : Nil
        Wire.write_message(@socket, 'H')
        @socket.flush
      end

      def send_sync : Nil
        Wire.write_message(@socket, 'S')
      end

      def flush : Nil
        @socket.flush
      end

      def read_message : {Char, Bytes}?
        Wire.read_typed_message(@socket)
      end

      def close : Nil
        begin
          Wire.write_message(@socket, 'X')
          @socket.flush
        rescue
        ensure
          @socket.close rescue nil
        end
      end

      private def collect_until_ready : {Array(String), Array(Array(String?))}
        columns = [] of String
        rows = [] of Array(String?)
        @last_fields = [] of FieldDescription
        @last_command_tag = ""
        captured_error : QueryError? = nil

        loop do
          msg = Wire.read_typed_message_into(@socket, @read_buf) || raise IO::EOFError.new("Server closed connection")
          msg_type, payload, @read_buf = msg
          case msg_type
          when 'T'
            @last_fields = Wire.parse_row_description(payload)
            columns = @last_fields.map(&.name)
          when 't'
            @last_param_oids = Wire.parse_parameter_description(payload)
          when 'n'
            @last_fields = [] of FieldDescription
            columns = [] of String
          when 'D'
            rows << Wire.parse_data_row(payload)
          when 'C'
            @last_command_tag = Wire.read_cstring(IO::Memory.new(payload, writable: false))
          when 'I'
            @last_command_tag = ""
          when '1', '2', '3', 's'
            # ParseComplete, BindComplete, CloseComplete, PortalSuspended
          when 'E'
            captured_error ||= Wire.parse_error_response(payload)
          when 'Z'
            @ready_status = payload.empty? ? 'I' : payload[0].chr
            break
          end
        end

        if err = captured_error
          raise err
        end
        {columns, rows}
      end
    end
  end
end
