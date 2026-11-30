using System.Globalization;
using System.Text;
using LogForge.Core.Analytics;
using LogForge.Core.Models;
using LogForge.Core.Query;
using LogForge.Core.Storage;

namespace LogForge.Tui;

public sealed record TuiRenderResult(
    string[] Lines,
    IReadOnlyList<LogEvent> VisibleEvents,
    IReadOnlyList<SidebarNode> SidebarNodes);

public sealed record SidebarNode(string Label, string? Machine, string? RunId, int EventCount, int ErrorCount);

/// <summary>
/// Deterministic ANSI-capable frame renderer for LogForge.Tui.
/// Produces exact terminal rows so rendering can be verified in unit tests without a TTY.
/// </summary>
public static class TuiRenderer
{
    public static TuiRenderResult RenderFrame(
        LogEventStore store,
        SavedFilterStore filterStore,
        TuiState state,
        int width,
        int height,
        string? title = "LogForge TUI",
        bool useAnsiColors = true)
    {
        width = Math.Max(40, width);
        height = Math.Max(12, height);

        IReadOnlyList<LogEvent> rawSnapshot = state.IsPaused
            ? store.GetSnapshot().Where(e => e.SequenceId <= state.PausedAtSequenceId).ToList()
            : store.GetSnapshot();

        int bufferedCount = state.IsPaused ? store.CountAfter(state.PausedAtSequenceId) : 0;
        var filtered = LogQueryEvaluator.Filter(rawSnapshot, state.Filter);

        var tree = LogGrouping.BuildMachineRunTree(rawSnapshot);
        var sidebarNodes = new List<SidebarNode>
        {
            new("All Events", null, null, rawSnapshot.Count, rawSnapshot.Count(e => e.Level >= LogSeverity.Error))
        };
        foreach (var m in tree)
        {
            sidebarNodes.Add(new SidebarNode(m.Machine, m.Machine, null, m.EventCount, m.ErrorCount));
            foreach (var r in m.Runs)
            {
                sidebarNodes.Add(new SidebarNode("  " + r.Key, m.Machine, r.RunId, r.EventCount, r.ErrorCount));
            }
        }

        if (filtered.Count == 0)
        {
            state.SelectedEventIndex = 0;
            state.EventScrollOffset = 0;
        }
        else
        {
            if (state.IsFollowing && !state.IsPaused)
                state.SelectedEventIndex = filtered.Count - 1;
            state.SelectedEventIndex = Math.Clamp(state.SelectedEventIndex, 0, filtered.Count - 1);
        }

        var lines = new List<string>(height);

        // 1. Header bar
        string modeTag = state.IsPaused
            ? $"PAUSED (+{bufferedCount} buffered)"
            : (state.IsFollowing ? "LIVE FOLLOW" : "LIVE");

        string headerText = $" {title} | {modeTag} | {filtered.Count}/{rawSnapshot.Count} events | Group:{state.Filter.GroupBy} | Q:{state.Filter.SearchQuery ?? "*"}";
        lines.Add(Colorize(PadOrTrim(headerText, width), useAnsiColors, state.IsPaused ? "\x1b[43;30;1m" : "\x1b[44;97;1m"));

        // 2. Level / Prompt bar
        string bar2;
        if (state.InputMode == TuiInputMode.Search)
        {
            bar2 = $" Search> {state.InputBuffer}_  (Enter apply, Esc cancel)";
        }
        else if (state.InputMode == TuiInputMode.SaveFilterName)
        {
            bar2 = $" Save Filter As> {state.InputBuffer}_  (Enter save, Esc cancel)";
        }
        else
        {
            var lvls = string.Join(" ", Enum.GetValues<LogSeverity>().Select(l =>
            {
                bool on = state.Filter.Levels is null || state.Filter.Levels.Contains(l);
                return on ? $"[{(int)l + 1}:{l.ToShortTag()}]" : $" {(int)l + 1}:--- ";
            }));
            bar2 = $" Levels: {lvls} | {state.StatusMessage}";
        }
        lines.Add(Colorize(PadOrTrim(bar2, width), useAnsiColors, "\x1b[48;5;236;97m"));

        // Compute layout heights
        int footerRows = 1;
        int detailRows = state.ShowDetails ? Math.Min(6, Math.Max(4, height / 4)) : 0;
        int bodyRows = Math.Max(3, height - 2 - detailRows - footerRows);

        int sidebarWidth = state.ShowSidebar ? Math.Min(30, width / 3) : 0;
        int mainWidth = state.ShowSidebar ? Math.Max(20, width - sidebarWidth - 1) : width;

        // Adjust event scroll offset
        if (filtered.Count > 0)
        {
            if (state.SelectedEventIndex < state.EventScrollOffset)
                state.EventScrollOffset = state.SelectedEventIndex;
            else if (state.SelectedEventIndex >= state.EventScrollOffset + bodyRows)
                state.EventScrollOffset = state.SelectedEventIndex - bodyRows + 1;
            state.EventScrollOffset = Math.Clamp(state.EventScrollOffset, 0, Math.Max(0, filtered.Count - bodyRows));
        }

        // Saved filters / Waterfall / Patterns modal overlay or body rows
        if (state.InputMode == TuiInputMode.Waterfall)
        {
            var wf = WaterfallAnalyzer.BuildWaterfall(filtered, state.Filter.RunId);
            for (int row = 0; row < bodyRows; row++)
            {
                if (row == 0)
                {
                    lines.Add(Colorize(PadOrTrim($" WATERFALL Run={wf.RunId ?? "*"} Total={wf.TotalDurationMs:F1}ms Gaps={wf.Gaps.Count} (Esc/v close)", width), useAnsiColors, "\x1b[46;30m"));
                }
                else if (row - 1 < wf.Bars.Count)
                {
                    var b = wf.Bars[row - 1];
                    int barArea = Math.Max(10, width - 46);
                    double tot = Math.Max(1.0, wf.TotalDurationMs);
                    int startCol = (int)Math.Clamp((b.StartOffsetMs / tot) * barArea, 0, barArea - 1);
                    int lenCol = (int)Math.Clamp((b.DurationMs / tot) * barArea, 1, barArea - startCol);
                    var gantt = new string(' ', startCol) + new string('=', lenCol) + new string(' ', Math.Max(0, barArea - startCol - lenCol));
                    var errTag = b.ErrorCount > 0 ? $"!{b.ErrorCount}" : "  ";
                    var txt = $" {PadOrTrim(b.Stage, 18)} [{gantt}] {b.DurationMs,7:F1}ms {errTag}";
                    lines.Add(Colorize(PadOrTrim(txt, width), useAnsiColors, b.ErrorCount > 0 ? "\x1b[91m" : "\x1b[36m"));
                }
                else
                {
                    lines.Add(new string(' ', width));
                }
            }
        }
        else if (state.InputMode == TuiInputMode.Patterns)
        {
            var patterns = DrainPatternMiner.Mine(filtered, Math.Max(10, bodyRows));
            for (int row = 0; row < bodyRows; row++)
            {
                if (row == 0)
                {
                    lines.Add(Colorize(PadOrTrim($" DRAIN3 PATTERNS ({patterns.Count} clusters) (Esc/p close)", width), useAnsiColors, "\x1b[46;30m"));
                }
                else if (row - 1 < patterns.Count)
                {
                    var p = patterns[row - 1];
                    var tag = p.IsNew ? "NEW" : "   ";
                    var txt = $" {p.PatternId} {tag} {p.Count,5} ({p.Percentage,5:F1}%) err:{p.ErrorCount,-3} | {p.Template}";
                    lines.Add(Colorize(PadOrTrim(txt, width), useAnsiColors, p.ErrorCount > 0 ? "\x1b[91m" : (p.IsNew ? "\x1b[33m" : "\x1b[37m")));
                }
                else
                {
                    lines.Add(new string(' ', width));
                }
            }
        }
        else if (state.InputMode == TuiInputMode.SavedFilters)
        {
            var saved = filterStore.GetAll();
            state.SelectedFilterIndex = saved.Count == 0 ? 0 : Math.Clamp(state.SelectedFilterIndex, 0, saved.Count - 1);
            for (int row = 0; row < bodyRows; row++)
            {
                if (row == 0)
                {
                    lines.Add(PadOrTrim(" SAVED FILTERS (Enter=Apply, d=Delete, Esc=Close)", width));
                }
                else if (row - 1 < saved.Count)
                {
                    int idx = row - 1;
                    var f = saved[idx];
                    var prefix = idx == state.SelectedFilterIndex ? "> " : "  ";
                    var text = $"{prefix}{f.Name} — {f.Description ?? f.SearchQuery ?? ""}";
                    lines.Add(idx == state.SelectedFilterIndex
                        ? Colorize(PadOrTrim(text, width), useAnsiColors, "\x1b[46;30m")
                        : PadOrTrim(text, width));
                }
                else
                {
                    lines.Add(new string(' ', width));
                }
            }
        }
        else
        {
            for (int row = 0; row < bodyRows; row++)
            {
                var sb = new StringBuilder(width + 16);
                if (state.ShowSidebar)
                {
                    string sideCell;
                    bool sideSelected = row == state.SelectedSidebarIndex;
                    if (row < sidebarNodes.Count)
                    {
                        var node = sidebarNodes[row];
                        var countStr = node.ErrorCount > 0 ? $"{node.EventCount}!{node.ErrorCount}" : $"{node.EventCount}";
                        int labelCap = Math.Max(4, sidebarWidth - countStr.Length - 2);
                        sideCell = $"{PadOrTrim(node.Label, labelCap)} {countStr}";
                        sideCell = PadOrTrim(sideCell, sidebarWidth);
                        if (sideSelected)
                            sideCell = Colorize(sideCell, useAnsiColors, state.Focus == TuiFocusPane.Sidebar ? "\x1b[46;30m" : "\x1b[48;5;238;97m");
                    }
                    else
                    {
                        sideCell = new string(' ', sidebarWidth);
                    }
                    sb.Append(sideCell);
                    sb.Append('|');
                }

                int eventIdx = state.EventScrollOffset + row;
                if (eventIdx < filtered.Count)
                {
                    var evt = filtered[eventIdx];
                    bool selected = eventIdx == state.SelectedEventIndex;
                    bool bookmarked = state.Bookmarks.Contains(evt.SequenceId);
                    string star = bookmarked ? "*" : " ";
                    string timeCell = state.DeltaMode switch
                    {
                        TuiDeltaMode.DeltaPrev when eventIdx > 0 =>
                            FormatDeltaMs((evt.TimestampUtc - filtered[eventIdx - 1].TimestampUtc).TotalMilliseconds),
                        TuiDeltaMode.DeltaAnchor when state.AnchorSequenceId.HasValue =>
                            FormatDeltaFromSeq(filtered, state.AnchorSequenceId.Value, evt.TimestampUtc),
                        _ => evt.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)
                    };
                    string art = evt.Artifacts.Count > 0
                        ? (evt.Artifacts.Any(a => a.Kind == LogArtifact.KindPlaywrightTrace) ? "[IMG/TRC]" : "[IMG]")
                        : "";
                    string ms = evt.ElapsedMs.HasValue ? $"{evt.ElapsedMs.Value:F0}ms" : "";
                    string run = string.IsNullOrWhiteSpace(evt.RunId) ? evt.Machine : $"{evt.Machine}/{evt.RunId}";
                    string lineText = $"{star}{timeCell} {evt.Level.ToShortTag()} {PadOrTrim(run, 20)} {PadOrTrim(evt.Stage ?? "", 12)} {ms,6} {art} {evt.Message}";
                    string cell = PadOrTrim(lineText, mainWidth);
                    if (selected)
                        cell = Colorize(cell, useAnsiColors, "\x1b[48;5;24;97;1m");
                    else
                        cell = Colorize(cell, useAnsiColors, LevelAnsi(evt.Level));
                    sb.Append(cell);
                }
                else
                {
                    sb.Append(new string(' ', mainWidth));
                }

                lines.Add(sb.ToString());
            }
        }

        // 3. Inspector pane
        if (state.ShowDetails)
        {
            var sel = filtered.Count > 0 ? filtered[state.SelectedEventIndex] : null;
            var detailLines = BuildDetailLines(sel, width);
            for (int i = 0; i < detailRows; i++)
            {
                string dl = i < detailLines.Length ? detailLines[i] : string.Empty;
                lines.Add(Colorize(PadOrTrim(dl, width), useAnsiColors, i == 0 ? "\x1b[48;5;235;36m" : "\x1b[48;5;233;37m"));
            }
        }

        // 4. Footer keybindings
        string footer = " [Space]Pause [f]Follow [/]Query [b]Bm [u]JumpBm [e]JumpErr [t]Delta [v]Waterfall [p]Patterns [s]Filters [o]Open [w]Export [q]Quit";
        lines.Add(Colorize(PadOrTrim(footer, width), useAnsiColors, "\x1b[48;5;235;97m"));

        return new TuiRenderResult(lines.ToArray(), filtered, sidebarNodes);
    }

    private static string FormatDeltaFromSeq(IReadOnlyList<LogEvent> events, long anchorSeq, DateTimeOffset ts)
    {
        foreach (var e in events)
        {
            if (e.SequenceId == anchorSeq)
                return FormatDeltaMs((ts - e.TimestampUtc).TotalMilliseconds);
        }
        return ts.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
    }

    private static string FormatDeltaMs(double ms)
    {
        string sign = ms >= 0 ? "+" : "-";
        double abs = Math.Abs(ms);
        if (abs < 1000) return $"{sign}{abs,7:F1}ms";
        if (abs < 60_000) return $"{sign}{abs / 1000.0,7:F2}s ";
        return $"{sign}{abs / 60_000.0,7:F2}m ";
    }

    private static string[] BuildDetailLines(LogEvent? evt, int width)
    {
        if (evt is null)
            return [" Inspector: (no event selected)"];

        var props = evt.Properties.Count == 0
            ? "(none)"
            : string.Join(", ", evt.Properties.Select(kv => $"{kv.Key}={Convert.ToString(kv.Value, CultureInfo.InvariantCulture)}"));

        var arts = evt.Artifacts.Count == 0
            ? "(none)"
            : string.Join(" | ", evt.Artifacts.Select(a => $"{a.Kind}:{a.Path}"));

        return
        [
            $" Inspector #{evt.SequenceId} | {evt.TimestampUtc:O} | {evt.Level} | {evt.Logger} | Machine={evt.Machine} Run={evt.RunId ?? "-"} Stage={evt.Stage ?? "-"}",
            $" Message: {evt.Message}",
            $" Props: {props}",
            $" Artifacts: {arts}",
            string.IsNullOrWhiteSpace(evt.Exception) ? " Exception: (none)" : $" Exception: {evt.Exception.Replace('\r', ' ').Replace('\n', ' ')}"
        ];
    }

    private static string LevelAnsi(LogSeverity level) => level switch
    {
        LogSeverity.Trace => "\x1b[90m",
        LogSeverity.Debug => "\x1b[34m",
        LogSeverity.Info => "\x1b[32m",
        LogSeverity.Warn => "\x1b[33m",
        LogSeverity.Error => "\x1b[91m",
        LogSeverity.Fatal => "\x1b[95;1m",
        _ => "\x1b[37m"
    };

    private static string Colorize(string text, bool enabled, string ansiPrefix) =>
        enabled ? $"{ansiPrefix}{text}\x1b[0m" : text;

    private static string PadOrTrim(string text, int width)
    {
        if (width <= 0) return string.Empty;
        if (text.Length == width) return text;
        if (text.Length > width) return width > 1 ? text[..(width - 1)] + "…" : text[..width];
        return text.PadRight(width);
    }
}
