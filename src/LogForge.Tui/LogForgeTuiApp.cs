using LogForge.Core.Artifacts;
using LogForge.Core.Models;
using LogForge.Core.Query;
using LogForge.Core.Storage;

namespace LogForge.Tui;

/// <summary>
/// Standalone or embeddable interactive ANSI terminal viewer.
/// Call LogForgeTuiApp.Run(store, filterStore) from any .NET console program.
/// </summary>
public static class LogForgeTuiApp
{
    public static void Run(
        LogEventStore store,
        SavedFilterStore filterStore,
        TuiOptions? options = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(filterStore);

        options ??= new TuiOptions();
        var state = new TuiState();
        if (!string.IsNullOrWhiteSpace(options.StatusBanner))
            state.StatusMessage = options.StatusBanner;

        bool prevCursorVisible = true;
        if (OperatingSystem.IsWindows())
        {
            try { prevCursorVisible = Console.CursorVisible; } catch { }
        }

        Console.Write("\x1b[?1049h\x1b[2J\x1b[H");
        try { Console.CursorVisible = false; } catch { }

        try
        {
            while (!ct.IsCancellationRequested)
            {
                int width = SafeWindowWidth();
                int height = SafeWindowHeight();

                var frame = TuiRenderer.RenderFrame(store, filterStore, state, width, height, options.Title, useAnsiColors: true);
                DrawFrame(frame.Lines);

                // Drain available keystrokes or wait up to 100ms
                var waitUntil = DateTime.UtcNow.AddMilliseconds(100);
                while (DateTime.UtcNow < waitUntil && !ct.IsCancellationRequested)
                {
                    if (Console.KeyAvailable)
                    {
                        var key = Console.ReadKey(intercept: true);
                        if (!HandleKey(key, store, filterStore, state, frame, height))
                            return;
                        break;
                    }
                    Thread.Sleep(15);
                }
            }
        }
        finally
        {
            try { Console.CursorVisible = prevCursorVisible; } catch { }
            Console.Write("\x1b[?1049l\x1b[0m");
        }
    }

    private static bool HandleKey(
        ConsoleKeyInfo key,
        LogEventStore store,
        SavedFilterStore filterStore,
        TuiState state,
        TuiRenderResult frame,
        int height)
    {
        if (state.InputMode is TuiInputMode.Search or TuiInputMode.SaveFilterName)
        {
            if (key.Key == ConsoleKey.Escape)
            {
                state.InputMode = TuiInputMode.Normal;
                state.InputBuffer = string.Empty;
                return true;
            }
            if (key.Key == ConsoleKey.Enter)
            {
                if (state.InputMode == TuiInputMode.Search)
                {
                    state.Filter.SearchQuery = string.IsNullOrWhiteSpace(state.InputBuffer) ? null : state.InputBuffer;
                    state.StatusMessage = state.Filter.SearchQuery is null ? "Query cleared" : $"Query: {state.Filter.SearchQuery}";
                }
                else if (state.InputMode == TuiInputMode.SaveFilterName && !string.IsNullOrWhiteSpace(state.InputBuffer))
                {
                    var saved = SavedFilter.FromLogFilter(state.InputBuffer.Trim(), state.Filter);
                    filterStore.Save(saved);
                    state.StatusMessage = $"Saved filter '{saved.Name}'";
                }
                state.InputMode = TuiInputMode.Normal;
                state.InputBuffer = string.Empty;
                return true;
            }
            if (key.Key == ConsoleKey.Backspace && state.InputBuffer.Length > 0)
            {
                state.InputBuffer = state.InputBuffer[..^1];
                return true;
            }
            if (!char.IsControl(key.KeyChar))
            {
                state.InputBuffer += key.KeyChar;
            }
            return true;
        }

        if (state.InputMode is TuiInputMode.Waterfall or TuiInputMode.Patterns)
        {
            if (key.Key is ConsoleKey.Escape or ConsoleKey.V or ConsoleKey.P)
            {
                state.InputMode = TuiInputMode.Normal;
            }
            return true;
        }

        if (state.InputMode == TuiInputMode.SavedFilters)
        {
            var filters = filterStore.GetAll();
            switch (key.Key)
            {
                case ConsoleKey.Escape:
                    state.InputMode = TuiInputMode.Normal;
                    break;
                case ConsoleKey.UpArrow:
                    state.SelectedFilterIndex = Math.Max(0, state.SelectedFilterIndex - 1);
                    break;
                case ConsoleKey.DownArrow:
                    state.SelectedFilterIndex = Math.Min(Math.Max(0, filters.Count - 1), state.SelectedFilterIndex + 1);
                    break;
                case ConsoleKey.Enter when filters.Count > 0:
                    var chosen = filters[Math.Clamp(state.SelectedFilterIndex, 0, filters.Count - 1)];
                    state.Filter = chosen.ToLogFilter();
                    state.Filter.Levels ??= new HashSet<LogSeverity>(Enum.GetValues<LogSeverity>());
                    state.StatusMessage = $"Applied '{chosen.Name}'";
                    state.InputMode = TuiInputMode.Normal;
                    break;
                case ConsoleKey.D when filters.Count > 0:
                    var del = filters[Math.Clamp(state.SelectedFilterIndex, 0, filters.Count - 1)];
                    filterStore.Delete(del.Name);
                    state.StatusMessage = $"Deleted '{del.Name}'";
                    break;
            }
            return true;
        }

        switch (key.Key)
        {
            case ConsoleKey.Q:
                return false;
            case ConsoleKey.Spacebar:
                if (!state.IsPaused)
                {
                    state.IsPaused = true;
                    state.PausedAtSequenceId = store.LatestSequenceId;
                    state.StatusMessage = "Paused — incoming events still buffering";
                }
                else
                {
                    state.IsPaused = false;
                    state.StatusMessage = "Resumed live stream";
                }
                break;
            case ConsoleKey.F:
                state.IsFollowing = !state.IsFollowing;
                state.StatusMessage = state.IsFollowing ? "Follow ON" : "Follow OFF";
                break;
            case ConsoleKey.G:
                state.ShowSidebar = !state.ShowSidebar;
                break;
            case ConsoleKey.D:
                state.ShowDetails = !state.ShowDetails;
                break;
            case ConsoleKey.Tab:
                state.Focus = state.Focus == TuiFocusPane.Events ? TuiFocusPane.Sidebar : TuiFocusPane.Events;
                break;
            case ConsoleKey.M:
                var modes = Enum.GetValues<GroupByMode>();
                state.Filter.GroupBy = modes[((int)state.Filter.GroupBy + 1) % modes.Length];
                state.StatusMessage = $"GroupBy: {state.Filter.GroupBy}";
                break;
            case ConsoleKey.B:
                if (frame.VisibleEvents.Count > 0)
                {
                    var evt = frame.VisibleEvents[Math.Clamp(state.SelectedEventIndex, 0, frame.VisibleEvents.Count - 1)];
                    if (!state.Bookmarks.Remove(evt.SequenceId))
                    {
                        state.Bookmarks.Add(evt.SequenceId);
                        state.AnchorSequenceId = evt.SequenceId;
                        state.StatusMessage = $"Bookmarked #{evt.SequenceId}";
                    }
                    else
                    {
                        state.StatusMessage = $"Removed bookmark #{evt.SequenceId}";
                    }
                }
                break;
            case ConsoleKey.U:
                JumpBookmark(state, frame.VisibleEvents, forward: (key.Modifiers & ConsoleModifiers.Shift) == 0);
                break;
            case ConsoleKey.E:
                JumpError(state, frame.VisibleEvents, forward: (key.Modifiers & ConsoleModifiers.Shift) == 0);
                break;
            case ConsoleKey.T:
                state.DeltaMode = state.DeltaMode switch
                {
                    TuiDeltaMode.Clock => TuiDeltaMode.DeltaPrev,
                    TuiDeltaMode.DeltaPrev => TuiDeltaMode.DeltaAnchor,
                    _ => TuiDeltaMode.Clock
                };
                state.StatusMessage = $"Time mode: {state.DeltaMode}";
                break;
            case ConsoleKey.V:
                state.InputMode = state.InputMode == TuiInputMode.Waterfall ? TuiInputMode.Normal : TuiInputMode.Waterfall;
                break;
            case ConsoleKey.P:
                state.InputMode = state.InputMode == TuiInputMode.Patterns ? TuiInputMode.Normal : TuiInputMode.Patterns;
                break;
            case ConsoleKey.S:
                if ((key.Modifiers & ConsoleModifiers.Shift) != 0)
                {
                    state.InputBuffer = string.Empty;
                    state.InputMode = TuiInputMode.SaveFilterName;
                }
                else
                {
                    state.InputMode = TuiInputMode.SavedFilters;
                }
                break;
            case ConsoleKey.Oem2: // '/'
                state.InputBuffer = state.Filter.SearchQuery ?? string.Empty;
                state.InputMode = TuiInputMode.Search;
                break;
            case ConsoleKey.C:
                store.Clear();
                state.SelectedEventIndex = 0;
                state.StatusMessage = "Cleared store";
                break;
            case ConsoleKey.W:
                var exportPath = Path.Combine(Path.GetTempPath(), $"logforge-export-{DateTime.UtcNow:yyyyMMddHHmmss}.ndjson");
                using (var fs = File.Create(exportPath))
                {
                    store.ExportNdjsonAsync(fs, state.Filter).GetAwaiter().GetResult();
                }
                state.StatusMessage = $"Exported: {exportPath}";
                break;
            case ConsoleKey.O:
                if (frame.VisibleEvents.Count > 0)
                {
                    var evt = frame.VisibleEvents[Math.Clamp(state.SelectedEventIndex, 0, frame.VisibleEvents.Count - 1)];
                    if (evt.Artifacts.Count > 0)
                    {
                        var res = ArtifactOpener.Open(evt.Artifacts[0]);
                        state.StatusMessage = res.Message;
                    }
                    else
                    {
                        state.StatusMessage = "Selected event has no artifacts";
                    }
                }
                break;
            case ConsoleKey.UpArrow:
                if (state.Focus == TuiFocusPane.Sidebar)
                {
                    state.SelectedSidebarIndex = Math.Max(0, state.SelectedSidebarIndex - 1);
                    ApplySidebarSelection(state, frame.SidebarNodes);
                }
                else
                {
                    state.IsFollowing = false;
                    state.SelectedEventIndex = Math.Max(0, state.SelectedEventIndex - 1);
                }
                break;
            case ConsoleKey.DownArrow:
                if (state.Focus == TuiFocusPane.Sidebar)
                {
                    state.SelectedSidebarIndex = Math.Min(Math.Max(0, frame.SidebarNodes.Count - 1), state.SelectedSidebarIndex + 1);
                    ApplySidebarSelection(state, frame.SidebarNodes);
                }
                else
                {
                    state.IsFollowing = false;
                    state.SelectedEventIndex = Math.Min(Math.Max(0, frame.VisibleEvents.Count - 1), state.SelectedEventIndex + 1);
                }
                break;
            case ConsoleKey.PageUp:
                state.IsFollowing = false;
                state.SelectedEventIndex = Math.Max(0, state.SelectedEventIndex - Math.Max(5, height / 2));
                break;
            case ConsoleKey.PageDown:
                state.IsFollowing = false;
                state.SelectedEventIndex = Math.Min(Math.Max(0, frame.VisibleEvents.Count - 1), state.SelectedEventIndex + Math.Max(5, height / 2));
                break;
            case ConsoleKey.Home:
                state.IsFollowing = false;
                state.SelectedEventIndex = 0;
                break;
            case ConsoleKey.End:
                state.SelectedEventIndex = Math.Max(0, frame.VisibleEvents.Count - 1);
                break;
            case ConsoleKey.D1 or ConsoleKey.D2 or ConsoleKey.D3 or ConsoleKey.D4 or ConsoleKey.D5 or ConsoleKey.D6:
                var lvl = (LogSeverity)(key.Key - ConsoleKey.D1);
                state.Filter.Levels ??= new HashSet<LogSeverity>(Enum.GetValues<LogSeverity>());
                if (!state.Filter.Levels.Remove(lvl))
                    state.Filter.Levels.Add(lvl);
                break;
        }

        if (key.KeyChar == '/')
        {
            state.InputBuffer = state.Filter.SearchQuery ?? string.Empty;
            state.InputMode = TuiInputMode.Search;
        }

        return true;
    }

    private static void JumpBookmark(TuiState state, IReadOnlyList<LogEvent> visible, bool forward)
    {
        if (visible.Count == 0 || state.Bookmarks.Count == 0)
        {
            state.StatusMessage = "No bookmarks set (press b to bookmark)";
            return;
        }
        state.IsFollowing = false;
        int cur = Math.Clamp(state.SelectedEventIndex, 0, visible.Count - 1);
        for (int step = 1; step <= visible.Count; step++)
        {
            int idx = forward ? (cur + step) % visible.Count : (cur - step + visible.Count) % visible.Count;
            if (state.Bookmarks.Contains(visible[idx].SequenceId))
            {
                state.SelectedEventIndex = idx;
                state.StatusMessage = $"Jumped to bookmark #{visible[idx].SequenceId}";
                return;
            }
        }
    }

    private static void JumpError(TuiState state, IReadOnlyList<LogEvent> visible, bool forward)
    {
        if (visible.Count == 0) return;
        state.IsFollowing = false;
        int cur = Math.Clamp(state.SelectedEventIndex, 0, visible.Count - 1);
        for (int step = 1; step <= visible.Count; step++)
        {
            int idx = forward ? (cur + step) % visible.Count : (cur - step + visible.Count) % visible.Count;
            if (visible[idx].Level >= LogSeverity.Error)
            {
                state.SelectedEventIndex = idx;
                state.StatusMessage = $"Jumped to error #{visible[idx].SequenceId}";
                return;
            }
        }
        state.StatusMessage = "No errors in current view";
    }

    private static void ApplySidebarSelection(TuiState state, IReadOnlyList<SidebarNode> nodes)
    {
        if (nodes.Count == 0) return;
        var node = nodes[Math.Clamp(state.SelectedSidebarIndex, 0, nodes.Count - 1)];
        state.Filter.Machine = node.Machine;
        state.Filter.RunId = node.RunId;
        state.StatusMessage = node.Machine is null
            ? "Showing all machines/runs"
            : $"Filtered: {node.Machine} / {node.RunId ?? "*"}";
    }

    private static string? _lastFramePayload;

    private static void DrawFrame(string[] lines)
    {
        var sb = new System.Text.StringBuilder(lines.Length * 128 + 32);
        // DECSET 2026 Synchronized Output: atomic tear-free frame swap on GPU terminals
        // (Ghostty, WezTerm, Kitty, Alacritty, Windows Terminal)
        sb.Append("\x1b[?2026h\x1b[H");
        for (int i = 0; i < lines.Length; i++)
        {
            sb.Append(lines[i]);
            if (i < lines.Length - 1)
                sb.Append("\r\n");
        }
        sb.Append("\x1b[?2026l");
        var payload = sb.ToString();
        if (string.Equals(payload, _lastFramePayload, StringComparison.Ordinal))
            return;
        _lastFramePayload = payload;
        Console.Write(payload);
    }

    private static int SafeWindowWidth()
    {
        try { return Math.Max(60, Console.WindowWidth); }
        catch { return 120; }
    }

    private static int SafeWindowHeight()
    {
        try { return Math.Max(16, Console.WindowHeight); }
        catch { return 32; }
    }
}
