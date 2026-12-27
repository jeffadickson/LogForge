using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LogForge.Core.Models;
using LogForge.Core.Protocol;

namespace LogForge.Core.Storage;

public sealed record ColumnarEncodeResult(
    byte[] Bytes,
    int EventCount,
    int TemplateCount,
    long RawNdjsonBytes,
    double CompressionRatio);

/// <summary>
/// CLP-inspired (Compressed Log Processor) template-encoded columnar log codec (.lfcol).
/// Extracts Drain-style message templates + variable tokens, dictionary-encodes repetitive
/// metadata columns (Logger, Machine, RunId, Stage, Template), delta-encodes timestamps,
/// and compresses the columnar block with GZip for high space savings over NDJSON.
/// </summary>
public static partial class ColumnarLogCodec
{
    private static readonly byte[] Magic = "LFCOL1\0\0"u8.ToArray();

    [GeneratedRegex(@"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|0x[0-9a-fA-F]+|\b\d+(?:\.\d+)?\b)", RegexOptions.Compiled)]
    private static partial Regex VariableTokenRegex();

    private sealed class ColumnarBlock
    {
        public int Version { get; set; } = 1;
        public List<string> DictTemplates { get; set; } = new();
        public List<string> DictLoggers { get; set; } = new();
        public List<string> DictMachines { get; set; } = new();
        public List<string> DictRuns { get; set; } = new();
        public List<string> DictStages { get; set; } = new();
        public long BaseTimestampMs { get; set; }
        public List<long> DeltaTimestampMs { get; set; } = new();
        public List<long> SequenceIds { get; set; } = new();
        public List<int> Levels { get; set; } = new();
        public List<int> TemplateIds { get; set; } = new();
        public List<List<string>> TemplateVars { get; set; } = new();
        public List<int> LoggerIds { get; set; } = new();
        public List<int> MachineIds { get; set; } = new();
        public List<int> RunIds { get; set; } = new();
        public List<int> StageIds { get; set; } = new();
        public List<double?> ElapsedMs { get; set; } = new();
        public List<string?> Exceptions { get; set; } = new();
        public List<string?> PropertiesJson { get; set; } = new();
    }

    public static ColumnarEncodeResult Encode(IReadOnlyList<LogEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        long rawBytes = 0;
        var block = new ColumnarBlock();
        var tplMap = new Dictionary<string, int>(StringComparer.Ordinal);
        var logMap = new Dictionary<string, int>(StringComparer.Ordinal);
        var macMap = new Dictionary<string, int>(StringComparer.Ordinal);
        var runMap = new Dictionary<string, int>(StringComparer.Ordinal);
        var stgMap = new Dictionary<string, int>(StringComparer.Ordinal);

        int Intern(Dictionary<string, int> map, List<string> dict, string? val)
        {
            if (string.IsNullOrEmpty(val)) return -1;
            if (!map.TryGetValue(val, out int id))
            {
                id = dict.Count;
                dict.Add(val);
                map[val] = id;
            }
            return id;
        }

        long prevTs = 0;
        for (int i = 0; i < events.Count; i++)
        {
            var e = events[i];
            rawBytes += Encoding.UTF8.GetByteCount(LogEventSerializer.SerializeNdjsonLine(e)) + 1;

            long ts = e.TimestampUtc.ToUnixTimeMilliseconds();
            if (i == 0)
            {
                block.BaseTimestampMs = ts;
                block.DeltaTimestampMs.Add(0);
            }
            else
            {
                block.DeltaTimestampMs.Add(ts - prevTs);
            }
            prevTs = ts;

            var (tpl, vars) = SplitTemplateAndVars(e.Message);
            block.SequenceIds.Add(e.SequenceId);
            block.Levels.Add((int)e.Level);
            block.TemplateIds.Add(Intern(tplMap, block.DictTemplates, tpl));
            block.TemplateVars.Add(vars);
            block.LoggerIds.Add(Intern(logMap, block.DictLoggers, e.Logger));
            block.MachineIds.Add(Intern(macMap, block.DictMachines, e.Machine));
            block.RunIds.Add(Intern(runMap, block.DictRuns, e.RunId));
            block.StageIds.Add(Intern(stgMap, block.DictStages, e.Stage));
            block.ElapsedMs.Add(e.ElapsedMs);
            block.Exceptions.Add(e.Exception);
            block.PropertiesJson.Add(e.Properties.Count == 0
                ? null
                : JsonSerializer.Serialize(e.Properties, LogEventSerializer.JsonOptions));
        }

        using var ms = new MemoryStream();
        ms.Write(Magic, 0, Magic.Length);
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            JsonSerializer.Serialize(gz, block, LogEventSerializer.JsonOptions);
        }
        var bytes = ms.ToArray();
        double ratio = bytes.Length > 0 && rawBytes > 0 ? (double)rawBytes / bytes.Length : 1.0;
        return new ColumnarEncodeResult(bytes, events.Count, block.DictTemplates.Count, rawBytes, ratio);
    }

    public static IReadOnlyList<LogEvent> Decode(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < Magic.Length || !payload[..Magic.Length].SequenceEqual(Magic))
            throw new InvalidDataException("Invalid .lfcol columnar header.");

        const int maxDecompressedBytes = 64 * 1024 * 1024;
        ColumnarBlock block;
        var body = payload[Magic.Length..].ToArray();
        bool isGzip = body.Length >= 2 && body[0] == 0x1F && body[1] == 0x8B;
        if (isGzip)
        {
            using var ms = new MemoryStream(body);
            using var gz = new GZipStream(ms, CompressionMode.Decompress);
            using var bounded = new MemoryStream();
            byte[] copyBuf = new byte[8192];
            int totalRead = 0;
            int read;
            while ((read = gz.Read(copyBuf, 0, copyBuf.Length)) > 0)
            {
                totalRead += read;
                if (totalRead > maxDecompressedBytes)
                    throw new InvalidDataException("Columnar payload exceeds maximum decompressed size.");
                bounded.Write(copyBuf, 0, read);
            }
            bounded.Position = 0;
            block = JsonSerializer.Deserialize<ColumnarBlock>(bounded, LogEventSerializer.JsonOptions)
                ?? throw new InvalidDataException("Corrupt .lfcol payload.");
        }
        else
        {
            if (body.Length > maxDecompressedBytes)
                throw new InvalidDataException("Columnar payload exceeds maximum decompressed size.");
            block = JsonSerializer.Deserialize<ColumnarBlock>(body, LogEventSerializer.JsonOptions)
                ?? throw new InvalidDataException("Corrupt .lfcol payload.");
        }

        if (block.SequenceIds is null || block.DeltaTimestampMs is null || block.Levels is null ||
            block.TemplateIds is null || block.TemplateVars is null || block.LoggerIds is null ||
            block.MachineIds is null || block.RunIds is null || block.StageIds is null ||
            block.ElapsedMs is null || block.Exceptions is null || block.PropertiesJson is null ||
            block.DictTemplates is null || block.DictLoggers is null || block.DictMachines is null ||
            block.DictRuns is null || block.DictStages is null)
        {
            throw new InvalidDataException("Missing columnar arrays or dictionaries in .lfcol payload.");
        }

        int count = block.SequenceIds.Count;
        if (block.DeltaTimestampMs.Count < count || block.Levels.Count < count ||
            block.TemplateIds.Count < count || block.TemplateVars.Count < count ||
            block.LoggerIds.Count < count || block.MachineIds.Count < count ||
            block.RunIds.Count < count || block.StageIds.Count < count ||
            block.ElapsedMs.Count < count || block.Exceptions.Count < count ||
            block.PropertiesJson.Count < count)
        {
            throw new InvalidDataException("Mismatched column lengths in .lfcol payload.");
        }

        static string LookupRequired(List<string> dict, int idx, string fallback)
        {
            if (idx == -1) return fallback;
            if (idx < -1 || idx >= dict.Count)
                throw new InvalidDataException($"Columnar dictionary index {idx} out of range (size {dict.Count}).");
            return dict[idx];
        }

        static string? LookupOptional(List<string> dict, int idx)
        {
            if (idx == -1) return null;
            if (idx < -1 || idx >= dict.Count)
                throw new InvalidDataException($"Columnar dictionary index {idx} out of range (size {dict.Count}).");
            return dict[idx];
        }

        long minMs = DateTimeOffset.MinValue.ToUnixTimeMilliseconds();
        long maxMs = DateTimeOffset.MaxValue.ToUnixTimeMilliseconds();

        var result = new List<LogEvent>(count);
        long ts = block.BaseTimestampMs;
        for (int i = 0; i < count; i++)
        {
            try
            {
                ts = checked(ts + block.DeltaTimestampMs[i]);
            }
            catch (OverflowException ex)
            {
                throw new InvalidDataException("Columnar timestamp delta overflow.", ex);
            }
            if (ts < minMs || ts > maxMs)
                throw new InvalidDataException("Columnar timestamp out of DateTimeOffset bounds.");

            var tpl = LookupRequired(block.DictTemplates, block.TemplateIds[i], string.Empty);
            var vars = block.TemplateVars[i] ?? throw new InvalidDataException("Null template vars entry.");
            var msg = ReconstructMessage(tpl, vars);
            var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            var pj = block.PropertiesJson[i];
            if (!string.IsNullOrWhiteSpace(pj))
            {
                using var doc = JsonDocument.Parse(pj);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    foreach (var prop in doc.RootElement.EnumerateObject())
                        props[prop.Name] = ConvertElem(prop.Value);
                }
            }

            result.Add(new LogEvent
            {
                SequenceId = block.SequenceIds[i],
                TimestampUtc = DateTimeOffset.FromUnixTimeMilliseconds(ts),
                Level = (LogSeverity)block.Levels[i],
                Message = msg,
                Logger = LookupRequired(block.DictLoggers, block.LoggerIds[i], "Default"),
                Machine = LookupRequired(block.DictMachines, block.MachineIds[i], "LOCAL"),
                RunId = LookupOptional(block.DictRuns, block.RunIds[i]),
                Stage = LookupOptional(block.DictStages, block.StageIds[i]),
                ElapsedMs = block.ElapsedMs[i],
                Exception = block.Exceptions[i],
                Properties = props
            });
        }
        return result;
    }

    private static (string Template, List<string> Vars) SplitTemplateAndVars(string message)
    {
        // Escape literal control sentinels (\x01, \x02) before substituting variable slots (\x01)
        var escaped = message.Contains('\x01') || message.Contains('\x02')
            ? message.Replace("\x02", "\x02\x02", StringComparison.Ordinal)
                     .Replace("\x01", "\x02\x01", StringComparison.Ordinal)
            : message;
        var vars = new List<string>();
        var tpl = VariableTokenRegex().Replace(escaped, m =>
        {
            vars.Add(m.Value);
            return "\x01";
        });
        return (tpl, vars);
    }

    private static string ReconstructMessage(string template, List<string> vars)
    {
        if (vars.Count == 0 && !template.Contains('\x02')) return template;
        var sb = new StringBuilder(template.Length + vars.Count * 8);
        int vi = 0;
        for (int i = 0; i < template.Length; i++)
        {
            char c = template[i];
            if (c == '\x02' && i + 1 < template.Length)
            {
                sb.Append(template[i + 1]);
                i++;
            }
            else if (c == '\x01' && vi < vars.Count)
            {
                sb.Append(vars[vi++]);
            }
            else
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    private static object? ConvertElem(JsonElement el) => el.ValueKind switch
    {
        JsonValueKind.String => el.GetString(),
        JsonValueKind.Number => el.TryGetInt64(out var l) ? l : el.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null => null,
        _ => el.Clone()
    };
}
