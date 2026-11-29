using System.Globalization;
using System.Text.Json;

namespace LogForge.Core.Units;

/// <summary>
/// Canonical SharpUnits SemanticQuantityRecord (version 1) wire model.
/// </summary>
public sealed record UnitQuantity(
    int Version,
    string Kind,
    double SiValue,
    string? DisplayUnit = null,
    double? StandardUncertainty = null);

/// <summary>
/// Converts SI-prefixed physical &amp; computing unit literals (e.g. "3000mV", "0.5s", "42degC", "10Mbps")
/// to coherent SI values and extracts SharpUnits SemanticQuantityRecord envelopes.
/// </summary>
public static class SharpUnitsSupport
{
    private static readonly (string Prefix, double Factor)[] SiPrefixes =
    [
        ("p", 1e-12),
        ("n", 1e-9),
        ("u", 1e-6),
        ("µ", 1e-6),
        ("μ", 1e-6),
        ("m", 1e-3),
        ("c", 1e-2),
        ("k", 1e3),
        ("M", 1e6),
        ("G", 1e9),
        ("T", 1e12)
    ];

    private static readonly Dictionary<string, (string BaseUnit, double Scale, double Offset)> SpecialUnits =
        new(StringComparer.Ordinal)
        {
            ["min"] = ("s", 60.0, 0.0),
            ["h"] = ("s", 3600.0, 0.0),
            ["hr"] = ("s", 3600.0, 0.0),
            ["degC"] = ("K", 1.0, 273.15),
            ["°C"] = ("K", 1.0, 273.15),
            ["℃"] = ("K", 1.0, 273.15),
            ["C"] = ("K", 1.0, 273.15),
            ["bar"] = ("Pa", 1e5, 0.0),
            ["g"] = ("kg", 1e-3, 0.0),
            ["kg"] = ("kg", 1.0, 0.0),
            ["mg"] = ("kg", 1e-6, 0.0),
            ["ug"] = ("kg", 1e-9, 0.0),
            ["KB"] = ("B", 1024.0, 0.0),
            ["MB"] = ("B", 1024.0 * 1024.0, 0.0),
            ["GB"] = ("B", 1024.0 * 1024.0 * 1024.0, 0.0),
            ["KiB"] = ("B", 1024.0, 0.0),
            ["MiB"] = ("B", 1024.0 * 1024.0, 0.0),
            ["GiB"] = ("B", 1024.0 * 1024.0 * 1024.0, 0.0),
            ["kbps"] = ("bps", 1e3, 0.0),
            ["Mbps"] = ("bps", 1e6, 0.0),
            ["Gbps"] = ("bps", 1e9, 0.0)
        };

    private static readonly HashSet<string> BaseUnits = new(StringComparer.Ordinal)
    {
        "V", "A", "Ohm", "Ω", "ohm", "W", "J", "Hz", "s", "m", "K", "Pa", "F", "H", "C", "N", "B", "bps", "rad", "%"
    };

    public static bool TryParseWithUnit(string? text, out double siValue, out string baseUnit)
    {
        siValue = 0;
        baseUnit = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
            return false;

        var trimmed = text.Trim();
        int split = 0;
        while (split < trimmed.Length)
        {
            char c = trimmed[split];
            if (char.IsDigit(c) || c is '+' or '-' or '.' or 'e' or 'E')
            {
                // Stop before 'e'/'E' if it's actually the start of a unit, not exponent
                if ((c is 'e' or 'E') && split + 1 < trimmed.Length && !char.IsDigit(trimmed[split + 1]) && trimmed[split + 1] is not ('+' or '-'))
                    break;
                split++;
            }
            else
            {
                break;
            }
        }

        if (split == 0)
            return false;

        var numPart = trimmed[..split];
        var unitPart = trimmed[split..].Trim();
        if (!double.TryParse(numPart, NumberStyles.Float, CultureInfo.InvariantCulture, out double rawVal))
            return false;

        if (string.IsNullOrEmpty(unitPart))
            return false;

        if (SpecialUnits.TryGetValue(unitPart, out var spec))
        {
            siValue = rawVal * spec.Scale + spec.Offset;
            baseUnit = spec.BaseUnit;
            return true;
        }

        if (BaseUnits.Contains(unitPart))
        {
            siValue = rawVal;
            baseUnit = NormalizeBaseUnit(unitPart);
            return true;
        }

        foreach (var (prefix, factor) in SiPrefixes)
        {
            if (unitPart.StartsWith(prefix, StringComparison.Ordinal) && unitPart.Length > prefix.Length)
            {
                var rem = unitPart[prefix.Length..];
                if (BaseUnits.Contains(rem))
                {
                    siValue = rawVal * factor;
                    baseUnit = NormalizeBaseUnit(rem);
                    return true;
                }
            }
        }

        return false;
    }

    private static string NormalizeBaseUnit(string unit) => unit switch
    {
        "Ω" or "ohm" => "Ohm",
        _ => unit
    };

    public static bool TryExtractQuantity(object? value, out UnitQuantity? quantity)
    {
        quantity = null;
        if (value is null) return false;

        if (value is UnitQuantity uq)
        {
            quantity = uq;
            return true;
        }

        if (value is IReadOnlyDictionary<string, object?> roDict)
        {
            return TryFromDict(roDict, out quantity);
        }

        if (value is IDictionary<string, object?> dict)
        {
            return TryFromDict(dict, out quantity);
        }

        if (value is JsonElement je && je.ValueKind == JsonValueKind.Object)
        {
            return TryFromJsonElement(je, out quantity);
        }

        // Reflection fallback for StaticQuantity or external SharpUnits.SemanticQuantityRecord
        var type = value.GetType();
        var kindProp = type.GetProperty("Kind");
        var siProp = type.GetProperty("SiValue");
        if (kindProp is not null && siProp is not null)
        {
            var kind = Convert.ToString(kindProp.GetValue(value), CultureInfo.InvariantCulture);
            var siObj = siProp.GetValue(value);
            if (!string.IsNullOrWhiteSpace(kind) && siObj is not null &&
                double.TryParse(Convert.ToString(siObj, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out double si))
            {
                var du = Convert.ToString(type.GetProperty("DisplayUnit")?.GetValue(value), CultureInfo.InvariantCulture);
                var uncObj = type.GetProperty("StandardUncertainty")?.GetValue(value);
                double? unc = uncObj is not null && double.TryParse(Convert.ToString(uncObj, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out double u) ? u : null;
                quantity = new UnitQuantity(1, kind, si, string.IsNullOrWhiteSpace(du) ? null : du, unc);
                return true;
            }
        }

        if (value is string s && s.TrimStart().StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(s);
                return TryFromJsonElement(doc.RootElement, out quantity);
            }
            catch
            {
                return false;
            }
        }

        return false;
    }

    private static bool TryFromDict(IEnumerable<KeyValuePair<string, object?>> dict, out UnitQuantity? quantity)
    {
        quantity = null;
        string? kind = null;
        double? si = null;
        string? du = null;
        double? unc = null;
        int version = 1;

        foreach (var kv in dict)
        {
            if (kv.Key.Equals("kind", StringComparison.OrdinalIgnoreCase))
                kind = Convert.ToString(kv.Value, CultureInfo.InvariantCulture);
            else if (kv.Key.Equals("siValue", StringComparison.OrdinalIgnoreCase) && kv.Value is not null)
            {
                if (double.TryParse(Convert.ToString(kv.Value, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out double d))
                    si = d;
            }
            else if (kv.Key.Equals("displayUnit", StringComparison.OrdinalIgnoreCase))
                du = Convert.ToString(kv.Value, CultureInfo.InvariantCulture);
            else if (kv.Key.Equals("standardUncertainty", StringComparison.OrdinalIgnoreCase) && kv.Value is not null)
            {
                if (double.TryParse(Convert.ToString(kv.Value, CultureInfo.InvariantCulture), NumberStyles.Float, CultureInfo.InvariantCulture, out double u))
                    unc = u;
            }
            else if (kv.Key.Equals("version", StringComparison.OrdinalIgnoreCase) && kv.Value is not null)
            {
                int.TryParse(Convert.ToString(kv.Value, CultureInfo.InvariantCulture), out version);
            }
        }

        if (!string.IsNullOrWhiteSpace(kind) && si.HasValue)
        {
            quantity = new UnitQuantity(version, kind, si.Value, string.IsNullOrWhiteSpace(du) ? null : du, unc);
            return true;
        }
        return false;
    }

    private static bool TryFromJsonElement(JsonElement el, out UnitQuantity? quantity)
    {
        quantity = null;
        if (el.ValueKind != JsonValueKind.Object) return false;

        string? kind = null;
        double? si = null;
        string? du = null;
        double? unc = null;
        int version = 1;

        foreach (var p in el.EnumerateObject())
        {
            if (p.Name.Equals("kind", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
                kind = p.Value.GetString();
            else if (p.Name.Equals("siValue", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Number)
                si = p.Value.GetDouble();
            else if (p.Name.Equals("displayUnit", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
                du = p.Value.GetString();
            else if (p.Name.Equals("standardUncertainty", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Number)
                unc = p.Value.GetDouble();
            else if (p.Name.Equals("version", StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.Number)
                version = p.Value.GetInt32();
        }

        if (!string.IsNullOrWhiteSpace(kind) && si.HasValue)
        {
            quantity = new UnitQuantity(version, kind, si.Value, du, unc);
            return true;
        }
        return false;
    }
}
