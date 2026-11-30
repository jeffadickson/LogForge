using System.Collections.ObjectModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using LogForge.Core.Models;

namespace LogForge.Core.Security;

public enum RedactionMode
{
    Erase = 0,
    Mask = 1,
    HmacHash = 2
}

public sealed class RedactionOptions
{
    public static readonly string[] DefaultFieldPatterns =
    [
        "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
        "authorization", "cookie", "credit_card", "creditcard", "ssn", "private_key"
    ];

    public bool Enabled { get; set; } = false;
    public RedactionMode Mode { get; set; } = RedactionMode.Erase;
    public HashSet<string> FieldPatterns { get; } = new(DefaultFieldPatterns, StringComparer.OrdinalIgnoreCase);
    public bool ScanSecretsInMessages { get; set; } = true;
    public string HmacKey { get; set; } = "logforge-default-redaction-key";
}

/// <summary>
/// Zero-dependency PII and secret redaction pipeline supporting Erase, Mask, and correlation-preserving HMAC-SHA256 hashing.
/// </summary>
public sealed partial class RedactionPipeline
{
    private readonly RedactionOptions _options;
    private readonly byte[] _hmacKeyBytes;

    public RedactionPipeline(RedactionOptions? options = null)
    {
        _options = options ?? new RedactionOptions();
        _hmacKeyBytes = Encoding.UTF8.GetBytes(string.IsNullOrEmpty(_options.HmacKey) ? "logforge-default-redaction-key" : _options.HmacKey);
    }

    public bool Enabled => _options.Enabled;
    public RedactionOptions Options => _options;

    public LogEvent Apply(LogEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        if (!_options.Enabled)
            return evt;

        var msg = _options.ScanSecretsInMessages ? RedactMessageText(evt.Message) : evt.Message;
        var ex = _options.ScanSecretsInMessages && !string.IsNullOrEmpty(evt.Exception)
            ? RedactMessageText(evt.Exception)
            : evt.Exception;

        bool propsChanged = false;
        Dictionary<string, object?>? newProps = null;
        if (evt.Properties.Count > 0)
        {
            newProps = new Dictionary<string, object?>(evt.Properties.Count, StringComparer.OrdinalIgnoreCase);
            foreach (var kv in evt.Properties)
            {
                var redactedVal = RedactProperty(kv.Key, kv.Value, ref propsChanged);
                newProps[kv.Key] = redactedVal;
            }
        }

        if (ReferenceEquals(msg, evt.Message) && ReferenceEquals(ex, evt.Exception) && !propsChanged)
            return evt;

        return evt with
        {
            Message = msg,
            Exception = ex,
            Properties = newProps is not null
                ? new ReadOnlyDictionary<string, object?>(newProps)
                : evt.Properties
        };
    }

    private object? RedactProperty(string path, object? value, ref bool changed)
    {
        if (value is null) return null;

        if (MatchesFieldPattern(path))
        {
            changed = true;
            return FormatRedacted(Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty);
        }

        if (value is IReadOnlyDictionary<string, object?> roDict)
        {
            var copy = new Dictionary<string, object?>(roDict.Count, StringComparer.OrdinalIgnoreCase);
            bool innerChanged = false;
            foreach (var kv in roDict)
                copy[kv.Key] = RedactProperty($"{path}.{kv.Key}", kv.Value, ref innerChanged);
            if (innerChanged) changed = true;
            return innerChanged ? new ReadOnlyDictionary<string, object?>(copy) : value;
        }

        if (value is IDictionary<string, object?> dict)
        {
            var copy = new Dictionary<string, object?>(dict.Count, StringComparer.OrdinalIgnoreCase);
            bool innerChanged = false;
            foreach (var kv in dict)
                copy[kv.Key] = RedactProperty($"{path}.{kv.Key}", kv.Value, ref innerChanged);
            if (innerChanged) changed = true;
            return innerChanged ? copy : value;
        }

        if (value is string s && _options.ScanSecretsInMessages)
        {
            var redacted = RedactMessageText(s);
            if (!ReferenceEquals(redacted, s))
            {
                changed = true;
                return redacted;
            }
        }

        return value;
    }

    private bool MatchesFieldPattern(string keyPath)
    {
        var leaf = keyPath;
        int dot = keyPath.LastIndexOf('.');
        if (dot >= 0 && dot + 1 < keyPath.Length)
            leaf = keyPath[(dot + 1)..];

        foreach (var pat in _options.FieldPatterns)
        {
            if (string.IsNullOrWhiteSpace(pat)) continue;
            if (pat.StartsWith("*.", StringComparison.Ordinal))
            {
                var suffix = pat[2..];
                if (string.Equals(leaf, suffix, StringComparison.OrdinalIgnoreCase) ||
                    keyPath.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }
            else if (string.Equals(keyPath, pat, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(leaf, pat, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    public string RedactMessageText(string text)
    {
        if (string.IsNullOrEmpty(text)) return text;

        var current = text;
        current = BearerRegex().Replace(current, m => "Bearer " + FormatRedacted(m.Groups[1].Value));
        current = JwtRegex().Replace(current, m => FormatRedacted(m.Value));
        current = KeyPrefixRegex().Replace(current, m => FormatRedacted(m.Value));
        current = KvSecretRegex().Replace(current, m => m.Groups[1].Value + FormatRedacted(m.Groups[2].Value));
        return current;
    }

    public string FormatRedacted(string raw) => _options.Mode switch
    {
        RedactionMode.Erase => "[REDACTED]",
        RedactionMode.Mask => raw.Length <= 4 ? "****" : "***" + raw[^4..],
        RedactionMode.HmacHash => ComputeHmacToken(raw),
        _ => "[REDACTED]"
    };

    private string ComputeHmacToken(string raw)
    {
        Span<byte> hash = stackalloc byte[32];
        HMACSHA256.HashData(_hmacKeyBytes, Encoding.UTF8.GetBytes(raw), hash);
        return "hmac:" + Convert.ToHexStringLower(hash[..8]);
    }

    [GeneratedRegex(@"Bearer\s+([A-Za-z0-9\-._~+/]+=*)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BearerRegex();

    [GeneratedRegex(@"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", RegexOptions.CultureInvariant)]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b", RegexOptions.CultureInvariant)]
    private static partial Regex KeyPrefixRegex();

    [GeneratedRegex(@"\b((?:password|passwd|secret|api_key|apikey|token)\s*[=:]\s*)([^\s,;""']+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KvSecretRegex();
}
