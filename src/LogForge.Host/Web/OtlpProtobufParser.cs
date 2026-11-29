using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using LogForge.Core.Models;
using LogForge.Core.Protocol;

namespace LogForge.Host.Web;

/// <summary>
/// Zero-dependency Protobuf binary wire decoder for OpenTelemetry ExportLogsServiceRequest
/// (POST /v1/logs with application/x-protobuf and OTLP/gRPC Export calls).
/// </summary>
public static class OtlpProtobufParser
{
    private const int WireVarint = 0;
    private const int WireFixed64 = 1;
    private const int WireLengthDelimited = 2;
    private const int WireFixed32 = 5;

    public static bool TryUnwrapGrpcFrame(ReadOnlySpan<byte> frame, out ReadOnlySpan<byte> message)
    {
        if (frame.Length < 5 || frame[0] != 0)
        {
            message = default;
            return false;
        }
        uint len = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(1, 4));
        if (5L + len > frame.Length)
        {
            message = default;
            return false;
        }
        message = frame.Slice(5, (int)len);
        return true;
    }

    public static byte[] BuildEmptyGrpcResponse() => [0, 0, 0, 0, 0];

    public static IReadOnlyList<LogEvent> ParseExportLogsRequest(ReadOnlySpan<byte> payload)
    {
        var results = new List<LogEvent>();
        var reader = new ProtoReader(payload);
        while (reader.TryReadTag(out int fieldNumber, out int wireType))
        {
            if (fieldNumber == 1 && wireType == WireLengthDelimited)
            {
                var rlSpan = reader.ReadBytes();
                ParseResourceLogs(rlSpan, results);
            }
            else
            {
                reader.Skip(wireType);
            }
        }
        return results;
    }

    private static void ParseResourceLogs(ReadOnlySpan<byte> data, List<LogEvent> results)
    {
        var resourceProps = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        var scopeSlices = new List<(int Offset, int Length)>();

        // Note: spans can't be stored in List, so track slices over raw array? We can process ScopeLogs inline
        // after collecting resource attributes in a two-pass scan (fast, zero-alloc on slices).
        var pass1 = new ProtoReader(data);
        while (pass1.TryReadTag(out int field, out int wire))
        {
            if (field == 1 && wire == WireLengthDelimited)
            {
                ParseResource(pass1.ReadBytes(), resourceProps);
            }
            else
            {
                pass1.Skip(wire);
            }
        }

        var pass2 = new ProtoReader(data);
        while (pass2.TryReadTag(out int field, out int wire))
        {
            if (field == 2 && wire == WireLengthDelimited)
            {
                ParseScopeLogs(pass2.ReadBytes(), resourceProps, results);
            }
            else
            {
                pass2.Skip(wire);
            }
        }
    }

    private static void ParseResource(ReadOnlySpan<byte> data, Dictionary<string, object?> props)
    {
        var reader = new ProtoReader(data);
        while (reader.TryReadTag(out int field, out int wire))
        {
            if (field == 1 && wire == WireLengthDelimited)
                ParseKeyValue(reader.ReadBytes(), props);
            else
                reader.Skip(wire);
        }
    }

    private static void ParseScopeLogs(
        ReadOnlySpan<byte> data,
        Dictionary<string, object?> resourceProps,
        List<LogEvent> results)
    {
        string scopeName = "OTLP";
        var pass1 = new ProtoReader(data);
        while (pass1.TryReadTag(out int field, out int wire))
        {
            if (field == 1 && wire == WireLengthDelimited)
            {
                var parsedName = ParseInstrumentationScopeName(pass1.ReadBytes());
                if (!string.IsNullOrWhiteSpace(parsedName))
                    scopeName = parsedName;
            }
            else
            {
                pass1.Skip(wire);
            }
        }

        var pass2 = new ProtoReader(data);
        while (pass2.TryReadTag(out int field, out int wire))
        {
            if (field == 2 && wire == WireLengthDelimited)
                results.Add(ParseLogRecord(pass2.ReadBytes(), scopeName, resourceProps));
            else
                pass2.Skip(wire);
        }
    }

    private static string? ParseInstrumentationScopeName(ReadOnlySpan<byte> data)
    {
        var reader = new ProtoReader(data);
        while (reader.TryReadTag(out int field, out int wire))
        {
            if (field == 1 && wire == WireLengthDelimited)
                return Encoding.UTF8.GetString(reader.ReadBytes());
            reader.Skip(wire);
        }
        return null;
    }

    private static LogEvent ParseLogRecord(
        ReadOnlySpan<byte> data,
        string scopeName,
        Dictionary<string, object?> resourceProps)
    {
        var props = new Dictionary<string, object?>(resourceProps, StringComparer.OrdinalIgnoreCase);
        long nanos = 0;
        long observedNanos = 0;
        int sevNum = 0;
        string? sevText = null;
        string message = string.Empty;

        var reader = new ProtoReader(data);
        while (reader.TryReadTag(out int field, out int wire))
        {
            switch (field)
            {
                case 1 when wire == WireFixed64:
                    nanos = (long)reader.ReadFixed64();
                    break;
                case 11 when wire == WireFixed64:
                    observedNanos = (long)reader.ReadFixed64();
                    break;
                case 2 when wire == WireVarint:
                    sevNum = (int)reader.ReadVarint();
                    break;
                case 3 when wire == WireLengthDelimited:
                    sevText = Encoding.UTF8.GetString(reader.ReadBytes());
                    break;
                case 5 when wire == WireLengthDelimited:
                    message = Convert.ToString(ParseAnyValue(reader.ReadBytes()), CultureInfo.InvariantCulture) ?? string.Empty;
                    break;
                case 6 when wire == WireLengthDelimited:
                    ParseKeyValue(reader.ReadBytes(), props);
                    break;
                case 9 when wire == WireLengthDelimited:
                {
                    var b = reader.ReadBytes();
                    if (b.Length > 0) props["TraceId"] = Convert.ToHexStringLower(b);
                    break;
                }
                case 10 when wire == WireLengthDelimited:
                {
                    var b = reader.ReadBytes();
                    if (b.Length > 0) props["SpanId"] = Convert.ToHexStringLower(b);
                    break;
                }
                default:
                    reader.Skip(wire);
                    break;
            }
        }

        long chosenNanos = nanos > 0 ? nanos : observedNanos;
        DateTimeOffset ts = DateTimeOffset.UtcNow;
        if (chosenNanos > 0)
        {
            long ticks = chosenNanos / 100;
            long maxDelta = DateTimeOffset.MaxValue.Ticks - DateTimeOffset.UnixEpoch.Ticks;
            ts = ticks > maxDelta ? DateTimeOffset.MaxValue : DateTimeOffset.UnixEpoch.AddTicks(ticks);
        }

        LogSeverity level = !string.IsNullOrWhiteSpace(sevText)
            ? LogSeverityExtensions.Parse(sevText, LogSeverity.Info)
            : MapSeverityNumber(sevNum);

        string? runId = props.TryGetValue("run.id", out var rVal) ? Convert.ToString(rVal, CultureInfo.InvariantCulture) : null;
        string? machine = props.TryGetValue("host.name", out var hVal) ? Convert.ToString(hVal, CultureInfo.InvariantCulture) : null;
        string? app = props.TryGetValue("service.name", out var aVal) ? Convert.ToString(aVal, CultureInfo.InvariantCulture) : null;

        return LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
        {
            TimestampUtc = ts,
            Level = level,
            Logger = scopeName,
            Message = message,
            RunId = runId,
            Machine = string.IsNullOrWhiteSpace(machine) ? Environment.MachineName : machine,
            Application = app,
            Properties = new ReadOnlyDictionary<string, object?>(props)
        });
    }

    private static void ParseKeyValue(ReadOnlySpan<byte> data, Dictionary<string, object?> target)
    {
        string? key = null;
        object? value = null;
        var reader = new ProtoReader(data);
        while (reader.TryReadTag(out int field, out int wire))
        {
            if (field == 1 && wire == WireLengthDelimited)
                key = Encoding.UTF8.GetString(reader.ReadBytes());
            else if (field == 2 && wire == WireLengthDelimited)
                value = ParseAnyValue(reader.ReadBytes());
            else
                reader.Skip(wire);
        }
        if (!string.IsNullOrWhiteSpace(key))
            target[key] = value;
    }

    private static object? ParseAnyValue(ReadOnlySpan<byte> data)
    {
        var reader = new ProtoReader(data);
        while (reader.TryReadTag(out int field, out int wire))
        {
            switch (field)
            {
                case 1 when wire == WireLengthDelimited:
                    return Encoding.UTF8.GetString(reader.ReadBytes());
                case 2 when wire == WireVarint:
                    return reader.ReadVarint() != 0;
                case 3 when wire == WireVarint:
                    return unchecked((long)reader.ReadVarint());
                case 4 when wire == WireFixed64:
                    return BitConverter.Int64BitsToDouble(unchecked((long)reader.ReadFixed64()));
                case 5 when wire == WireLengthDelimited:
                    return ParseArrayValue(reader.ReadBytes());
                case 6 when wire == WireLengthDelimited:
                {
                    var dict = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                    var sub = new ProtoReader(reader.ReadBytes());
                    while (sub.TryReadTag(out int sf, out int sw))
                    {
                        if (sf == 1 && sw == WireLengthDelimited)
                            ParseKeyValue(sub.ReadBytes(), dict);
                        else
                            sub.Skip(sw);
                    }
                    return dict;
                }
                case 7 when wire == WireLengthDelimited:
                    return Convert.ToHexStringLower(reader.ReadBytes());
                default:
                    reader.Skip(wire);
                    break;
            }
        }
        return null;
    }

    private static List<object?> ParseArrayValue(ReadOnlySpan<byte> data)
    {
        var list = new List<object?>();
        var reader = new ProtoReader(data);
        while (reader.TryReadTag(out int field, out int wire))
        {
            if (field == 1 && wire == WireLengthDelimited)
                list.Add(ParseAnyValue(reader.ReadBytes()));
            else
                reader.Skip(wire);
        }
        return list;
    }

    private static LogSeverity MapSeverityNumber(int num) => num switch
    {
        <= 0 => LogSeverity.Info,
        <= 4 => LogSeverity.Trace,
        <= 8 => LogSeverity.Debug,
        <= 12 => LogSeverity.Info,
        <= 16 => LogSeverity.Warn,
        <= 20 => LogSeverity.Error,
        _ => LogSeverity.Fatal
    };

    private ref struct ProtoReader
    {
        private ReadOnlySpan<byte> _buf;
        private int _pos;

        public ProtoReader(ReadOnlySpan<byte> buf)
        {
            _buf = buf;
            _pos = 0;
        }

        public bool TryReadTag(out int fieldNumber, out int wireType)
        {
            if (_pos >= _buf.Length)
            {
                fieldNumber = 0;
                wireType = 0;
                return false;
            }
            ulong tag = ReadVarint();
            fieldNumber = (int)(tag >> 3);
            wireType = (int)(tag & 0x07);
            if (fieldNumber <= 0)
                throw new InvalidDataException($"Invalid protobuf field number {fieldNumber}.");
            return true;
        }

        public ulong ReadVarint()
        {
            ulong result = 0;
            int shift = 0;
            while (shift < 64)
            {
                if (_pos >= _buf.Length)
                    throw new InvalidDataException("Truncated protobuf varint.");
                byte b = _buf[_pos++];
                result |= (ulong)(b & 0x7F) << shift;
                if ((b & 0x80) == 0)
                    return result;
                shift += 7;
            }
            throw new InvalidDataException("Malformed protobuf varint (>10 bytes).");
        }

        public ulong ReadFixed64()
        {
            if (_pos + 8 > _buf.Length)
                throw new InvalidDataException("Truncated protobuf fixed64.");
            ulong v = BinaryPrimitives.ReadUInt64LittleEndian(_buf.Slice(_pos, 8));
            _pos += 8;
            return v;
        }

        public ReadOnlySpan<byte> ReadBytes()
        {
            ulong lenU = ReadVarint();
            if (lenU > (ulong)(_buf.Length - _pos))
                throw new InvalidDataException("Truncated protobuf length-delimited field.");
            int len = (int)lenU;
            var slice = _buf.Slice(_pos, len);
            _pos += len;
            return slice;
        }

        public void Skip(int wireType)
        {
            switch (wireType)
            {
                case WireVarint:
                    _ = ReadVarint();
                    break;
                case WireFixed64:
                    if (_pos + 8 > _buf.Length) throw new InvalidDataException("Truncated protobuf fixed64 skip.");
                    _pos += 8;
                    break;
                case WireLengthDelimited:
                    _ = ReadBytes();
                    break;
                case WireFixed32:
                    if (_pos + 4 > _buf.Length) throw new InvalidDataException("Truncated protobuf fixed32 skip.");
                    _pos += 4;
                    break;
                default:
                    throw new InvalidDataException($"Unsupported protobuf wire type {wireType}.");
            }
        }
    }
}
