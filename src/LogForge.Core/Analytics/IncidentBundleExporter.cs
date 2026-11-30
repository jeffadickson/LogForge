using System.IO.Compression;
using System.Text;
using System.Text.Json;
using LogForge.Core.Artifacts;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;

namespace LogForge.Core.Analytics;

public sealed record BundleExportResult(
    int EventCount,
    int BundledArtifacts,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Exports a self-contained .lfpack (ZIP) forensic incident bundle containing:
/// events.ndjson, ArtifactPolicy-validated screenshots/traces under artifacts/,
/// manifest.json (bookmarks/annotations/colorRules/warnings), and an offline viewer.html.
/// </summary>
public static class IncidentBundleExporter
{
    public static BundleExportResult ExportToStream(
        Stream destination,
        IReadOnlyList<LogEvent> allEvents,
        LogFilter? filter = null,
        ArtifactPolicy? artifactPolicy = null,
        AnnotationStore? annotations = null,
        string engineName = ".NET 11")
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(allEvents);

        var filtered = LogQueryEvaluator.Filter(allEvents, filter);
        var policy = artifactPolicy ?? new ArtifactPolicy();
        var warnings = new List<string>();
        int bundledArtifacts = 0;

        using var archive = new ZipArchive(destination, ZipArchiveMode.Create, leaveOpen: true);

        var rewrittenEvents = new List<LogEvent>(filtered.Count);
        var addedZipPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var evt in filtered)
        {
            if (evt.Artifacts.Count == 0)
            {
                rewrittenEvents.Add(evt);
                continue;
            }

            var newArts = new List<LogArtifact>(evt.Artifacts.Count);
            for (int i = 0; i < evt.Artifacts.Count; i++)
            {
                var art = evt.Artifacts[i];
                if (Uri.TryCreate(art.Path, UriKind.Absolute, out var uri) &&
                    (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
                {
                    newArts.Add(art);
                    continue;
                }

                var status = policy.ValidateLocalFile(art.Path, out var resolvedPath, out var err);
                if (status != ArtifactValidationStatus.Ok)
                {
                    warnings.Add($"seq #{evt.SequenceId} artifact[{i}] skipped: {err}");
                    newArts.Add(art);
                    continue;
                }

                var safeName = SanitizeFileName(Path.GetFileName(resolvedPath));
                var relPath = $"artifacts/{evt.SequenceId}_{i}_{safeName}";
                if (addedZipPaths.Add(relPath))
                {
                    var entry = archive.CreateEntry(relPath, CompressionLevel.Optimal);
                    using var entryStream = entry.Open();
                    using var fs = new FileStream(resolvedPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    fs.CopyTo(entryStream);
                    bundledArtifacts++;
                }
                newArts.Add(art with { Path = relPath });
            }

            rewrittenEvents.Add(evt with { Artifacts = newArts });
        }

        // Write events.ndjson
        var ndjsonSb = new StringBuilder();
        foreach (var evt in rewrittenEvents)
            ndjsonSb.AppendLine(LogEventSerializer.SerializeNdjsonLine(evt));

        var eventsEntry = archive.CreateEntry("events.ndjson", CompressionLevel.Optimal);
        using (var es = eventsEntry.Open())
        {
            var bytes = Encoding.UTF8.GetBytes(ndjsonSb.ToString());
            es.Write(bytes, 0, bytes.Length);
        }

        // Write manifest.json
        var manifest = new
        {
            format = "logforge-lfpack",
            version = 1,
            exportedAtUtc = DateTimeOffset.UtcNow,
            engine = engineName,
            eventCount = rewrittenEvents.Count,
            bundledArtifacts,
            filterQuery = filter?.SearchQuery,
            annotations = annotations?.GetAnnotations() ?? Array.Empty<EventAnnotation>(),
            colorRules = annotations?.GetColorRules() ?? Array.Empty<ColorRule>(),
            warnings
        };
        var manifestEntry = archive.CreateEntry("manifest.json", CompressionLevel.Optimal);
        using (var ms = manifestEntry.Open())
        {
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(manifest, LogEventSerializer.JsonOptions));
            ms.Write(bytes, 0, bytes.Length);
        }

        // Write standalone offline viewer.html
        var viewerHtml = BuildOfflineViewerHtml(rewrittenEvents);
        var viewerEntry = archive.CreateEntry("viewer.html", CompressionLevel.Optimal);
        using (var vs = viewerEntry.Open())
        {
            var bytes = Encoding.UTF8.GetBytes(viewerHtml);
            vs.Write(bytes, 0, bytes.Length);
        }

        return new BundleExportResult(rewrittenEvents.Count, bundledArtifacts, warnings);
    }

    private static string SanitizeFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "artifact.bin";
        var sb = new StringBuilder(name.Length);
        foreach (char c in name)
            sb.Append(char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_');
        return sb.ToString();
    }

    private static string BuildOfflineViewerHtml(IReadOnlyList<LogEvent> events)
    {
        var jsonArray = JsonSerializer.Serialize(events, LogEventSerializer.JsonOptions)
            .Replace("</", "<\\/", StringComparison.Ordinal);

        return $$"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>LogForge Offline Incident Bundle (.lfpack)</title>
<style>
  body { margin:0; font-family: system-ui, sans-serif; background:#070b14; color:#e2e8f0; }
  header { padding:12px 16px; background:#0d1424; border-bottom:1px solid #1e293b; display:flex; gap:12px; align-items:center; }
  input { background:#10182b; color:#e2e8f0; border:1px solid #334155; border-radius:6px; padding:6px 10px; width:340px; }
  table { width:100%; border-collapse:collapse; font-size:12px; font-family: ui-monospace, monospace; }
  th, td { text-align:left; padding:5px 8px; border-bottom:1px solid #1e293b; }
  th { background:#10182b; position:sticky; top:0; }
  .ERR, .FTL { color:#f87171; } .WRN { color:#fbbf24; } .INF { color:#34d399; }
  a { color:#38bdf8; }
</style>
</head>
<body>
<header>
  <strong>LogForge Incident Bundle (.lfpack)</strong>
  <span id="cnt"></span>
  <input id="q" placeholder="Filter events..." />
</header>
<table><thead><tr><th>#</th><th>Time</th><th>Lvl</th><th>Machine</th><th>Run</th><th>Stage</th><th>ms</th><th>Logger</th><th>Message</th><th>Artifacts</th></tr></thead><tbody id="tb"></tbody></table>
<script>
const EVENTS = {{jsonArray}};
const tb = document.getElementById('tb'), q = document.getElementById('q'), cnt = document.getElementById('cnt');
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function render(){
  const needle = q.value.trim().toLowerCase();
  const rows = needle ? EVENTS.filter(e => JSON.stringify(e).toLowerCase().includes(needle)) : EVENTS;
  cnt.textContent = rows.length + ' / ' + EVENTS.length + ' events';
  tb.innerHTML = rows.map(e => {
    const arts = (e.artifacts||[]).map(a => `<a href="${esc(a.path)}" target="_blank">${esc(a.label||a.kind)}</a>`).join(' ');
    return `<tr class="${esc((e.level||'').slice(0,3).toUpperCase())}"><td>${e.sequenceId}</td><td>${esc((e.timestampUtc||'').slice(11,23))}</td><td>${esc(e.level)}</td><td>${esc(e.machine)}</td><td>${esc(e.runId||'')}</td><td>${esc(e.stage||'')}</td><td>${e.elapsedMs??''}</td><td>${esc(e.logger)}</td><td>${esc(e.message)}</td><td>${arts}</td></tr>`;
  }).join('');
}
q.addEventListener('input', render); render();
</script>
</body>
</html>
""";
    }
}
