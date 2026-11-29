namespace LogForge.Core.Models;

/// <summary>
/// Normalized log severity levels across .NET, Python, Rust, C++, and Chainsaw XML.
/// </summary>
public enum LogSeverity
{
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5
}

public static class LogSeverityExtensions
{
    public static string ToShortTag(this LogSeverity severity) => severity switch
    {
        LogSeverity.Trace => "TRC",
        LogSeverity.Debug => "DBG",
        LogSeverity.Info => "INF",
        LogSeverity.Warn => "WRN",
        LogSeverity.Error => "ERR",
        LogSeverity.Fatal => "FTL",
        _ => "INF"
    };

    public static LogSeverity Parse(string? value, LogSeverity fallback = LogSeverity.Info)
    {
        if (string.IsNullOrWhiteSpace(value))
            return fallback;

        return value.Trim().ToUpperInvariant() switch
        {
            "TRACE" or "TRC" or "FINEST" or "FINER" or "VERBOSE" or "VRB" => LogSeverity.Trace,
            "DEBUG" or "DBG" or "FINE" => LogSeverity.Debug,
            "INFO" or "INFORMATION" or "INF" => LogSeverity.Info,
            "WARN" or "WARNING" or "WRN" => LogSeverity.Warn,
            "ERROR" or "ERR" or "SEVERE" => LogSeverity.Error,
            "FATAL" or "CRITICAL" or "CRIT" or "FTL" or "EMERGENCY" => LogSeverity.Fatal,
            _ => int.TryParse(value, out var num) && Enum.IsDefined(typeof(LogSeverity), num)
                ? (LogSeverity)num
                : fallback
        };
    }
}
