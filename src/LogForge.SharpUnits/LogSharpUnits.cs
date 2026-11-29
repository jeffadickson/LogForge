using System.Collections.ObjectModel;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;
using LogForge.Core.Units;
using LogForge.StaticLogger;

namespace LogForge.SharpUnits;

/// <summary>
/// Wire-compatible physical quantity specification matching SharpUnits.SemanticQuantityRecord.
/// </summary>
public sealed record QuantitySpec(
    string Kind,
    double SiValue,
    string? DisplayUnit = null,
    double? StandardUncertainty = null)
{
    public StaticQuantity ToStaticQuantity() => new()
    {
        Version = 1,
        Kind = Kind,
        SiValue = SiValue,
        DisplayUnit = DisplayUnit,
        StandardUncertainty = StandardUncertainty
    };

    public UnitQuantity ToCoreQuantity() => new(1, Kind, SiValue, DisplayUnit, StandardUncertainty);
}

/// <summary>
/// First-class SharpUnits adapter for LogForge.
/// Supports standalone wire-compatible quantities everywhere, and strongly-typed
/// SharpUnits.Quantity / Measurement / SemanticQuantity overloads when built with HAS_SHARPUNITS.
/// </summary>
public static class LogSharpUnits
{
    public static void LogQuantity(
        string name,
        double siValue,
        string kind,
        string? displayUnit = null,
        double? standardUncertainty = null,
        params ReadOnlySpan<LogField> fields)
    {
        Log.Quantity(name, siValue, kind, displayUnit, standardUncertainty, fields);
    }

    public static void LogMeasurement(
        string name,
        double siValue,
        double standardUncertainty,
        string kind,
        string? displayUnit = null,
        params ReadOnlySpan<LogField> fields)
    {
        Log.Measurement(name, siValue, standardUncertainty, kind, displayUnit, fields);
    }

    public static LogEvent AppendQuantity(
        LogEventStore store,
        string message,
        string name,
        QuantitySpec spec,
        LogSeverity level = LogSeverity.Info,
        string? runId = null,
        string? stage = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(spec);

        var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
        {
            [name] = spec.ToCoreQuantity()
        };

        var evt = LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = level,
            Logger = "SharpUnits",
            Message = message,
            RunId = runId,
            Stage = stage,
            Properties = new ReadOnlyDictionary<string, object?>(props)
        });
        return store.Append(evt);
    }

#if HAS_SHARPUNITS
    public static void LogQuantity(
        string name,
        global::SharpUnits.Quantity quantity,
        string kind,
        string? displayUnit = null,
        params ReadOnlySpan<LogField> fields)
    {
        Log.Quantity(name, quantity.SiValue, kind, displayUnit, null, fields);
    }

    public static void LogMeasurement(
        string name,
        global::SharpUnits.Measurement measurement,
        string kind,
        string? displayUnit = null,
        params ReadOnlySpan<LogField> fields)
    {
        Log.Measurement(name, measurement.Value.SiValue, measurement.StandardUncertainty, kind, displayUnit, fields);
    }

    public static void LogSemanticQuantity(
        string name,
        global::SharpUnits.SemanticQuantity quantity,
        global::SharpUnits.QuantityKindRegistry kinds,
        string? displayUnit = null,
        global::SharpUnits.UnitRegistry? units = null,
        params ReadOnlySpan<LogField> fields)
    {
        // Validate against SharpUnits SemanticQuantityJson before logging
        _ = global::SharpUnits.SemanticQuantityJson.Serialize(quantity, kinds, displayUnit, units);
        Log.Quantity(name, quantity.Value.SiValue, quantity.Kind.Id, displayUnit, null, fields);
    }

    public static LogEvent ToLogForgeEvent(
        string message,
        string name,
        global::SharpUnits.SemanticQuantity quantity,
        global::SharpUnits.QuantityKindRegistry kinds,
        string? displayUnit = null,
        global::SharpUnits.UnitRegistry? units = null)
    {
        var json = global::SharpUnits.SemanticQuantityJson.Serialize(quantity, kinds, displayUnit, units);
        var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
        if (SharpUnitsSupport.TryExtractQuantity(json, out var uq) && uq is not null)
        {
            props[name] = uq;
        }
        return LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = LogSeverity.Info,
            Logger = "SharpUnits",
            Message = message,
            Properties = new ReadOnlyDictionary<string, object?>(props)
        });
    }
#endif
}
