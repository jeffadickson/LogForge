using System.Collections.ObjectModel;
using System.Xml.Linq;
using LogForge.Core.Models;

namespace LogForge.Core.Protocol;

/// <summary>
/// Parses Apache log4j / log4net XML events compatible with Apache Chainsaw (log4j:event).
/// </summary>
public static class ChainsawXmlParser
{
    private static readonly XNamespace Log4jNs = "http://jakarta.apache.org/log4j/";

    public static IReadOnlyList<LogEvent> ParseEvents(string? xmlPayload)
    {
        if (string.IsNullOrWhiteSpace(xmlPayload))
            return Array.Empty<LogEvent>();

        var trimmed = xmlPayload.Trim();
        // Strip XML declaration if present so we can wrap fragments in a namespace-aware root.
        if (trimmed.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase))
        {
            int endDecl = trimmed.IndexOf("?>", StringComparison.Ordinal);
            if (endDecl >= 0)
                trimmed = trimmed[(endDecl + 2)..].TrimStart();
        }

        string wrapped = $"<root xmlns:log4j=\"{Log4jNs.NamespaceName}\">{trimmed}</root>";
        XDocument doc;
        try
        {
            doc = XDocument.Parse(wrapped);
        }
        catch
        {
            return Array.Empty<LogEvent>();
        }

        var results = new List<LogEvent>();
        var eventElements = doc.Descendants().Where(e => e.Name.LocalName == "event");
        foreach (var el in eventElements)
        {
            var logger = (string?)el.Attribute("logger") ?? "log4net";
            var level = LogSeverityExtensions.Parse((string?)el.Attribute("level"), LogSeverity.Info);

            DateTimeOffset ts = DateTimeOffset.UtcNow;
            var tsAttr = (string?)el.Attribute("timestamp");
            if (long.TryParse(tsAttr, out var epochMs))
            {
                ts = DateTimeOffset.FromUnixTimeMilliseconds(epochMs);
            }
            else if (DateTimeOffset.TryParse(tsAttr, out var parsedTs))
            {
                ts = parsedTs.ToUniversalTime();
            }

            int? threadId = int.TryParse((string?)el.Attribute("thread"), out var tid) ? tid : null;
            var message = el.Elements().FirstOrDefault(x => x.Name.LocalName == "message")?.Value ?? string.Empty;
            var throwable = el.Elements().FirstOrDefault(x => x.Name.LocalName == "throwable")?.Value;

            var props = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
            var threadRaw = (string?)el.Attribute("thread");
            if (!string.IsNullOrWhiteSpace(threadRaw) && threadId is null)
                props["ThreadName"] = threadRaw;

            foreach (var data in el.Descendants().Where(x => x.Name.LocalName == "data"))
            {
                var name = (string?)data.Attribute("name");
                var val = (string?)data.Attribute("value");
                if (!string.IsNullOrWhiteSpace(name))
                    props[name] = val;
            }

            var evt = LogEventSerializer.NormalizeWithPromotedFields(new LogEvent
            {
                TimestampUtc = ts,
                Level = level,
                Logger = logger,
                Message = message,
                Exception = string.IsNullOrWhiteSpace(throwable) ? null : throwable,
                ThreadId = threadId,
                Machine = Environment.MachineName,
                Properties = new ReadOnlyDictionary<string, object?>(props)
            });

            results.Add(evt);
        }

        return results;
    }
}
