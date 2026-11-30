using LogForge.Core.Models;
using LogForge.Core.Query;

namespace LogForge.Tui;

public enum TuiInputMode
{
    Normal = 0,
    Search = 1,
    SavedFilters = 2,
    SaveFilterName = 3,
    Waterfall = 4,
    Patterns = 5
}

public enum TuiDeltaMode
{
    Clock = 0,
    DeltaPrev = 1,
    DeltaAnchor = 2
}

public enum TuiFocusPane
{
    Events = 0,
    Sidebar = 1
}

public sealed class TuiOptions
{
    public string? Title { get; set; } = "LogForge TUI";
    public string? StatusBanner { get; set; }
}

/// <summary>
/// Mutable UI state for the interactive LogForge ANSI TUI.
/// </summary>
public sealed class TuiState
{
    public LogFilter Filter { get; set; } = new()
    {
        Levels = new HashSet<LogSeverity>(Enum.GetValues<LogSeverity>())
    };

    public bool IsPaused { get; set; }
    public long PausedAtSequenceId { get; set; }
    public bool IsFollowing { get; set; } = true;
    public bool ShowSidebar { get; set; } = true;
    public bool ShowDetails { get; set; } = true;
    public TuiFocusPane Focus { get; set; } = TuiFocusPane.Events;
    public TuiInputMode InputMode { get; set; } = TuiInputMode.Normal;

    public int SelectedEventIndex { get; set; }
    public int EventScrollOffset { get; set; }
    public int SelectedSidebarIndex { get; set; }
    public int SelectedFilterIndex { get; set; }

    public string InputBuffer { get; set; } = string.Empty;
    public string StatusMessage { get; set; } = "Ready";
    public HashSet<long> Bookmarks { get; } = new();
    public long? AnchorSequenceId { get; set; }
    public TuiDeltaMode DeltaMode { get; set; } = TuiDeltaMode.Clock;
}
