using System.Windows;
using LogForge.Core.Analytics;
using LogForge.Core.Query;
using LogForge.Core.Storage;

namespace LogForge.Desktop.Windows;

public partial class LogViewerWindow : Window
{
    public LogViewerWindow()
    {
        InitializeComponent();
        Closed += (_, _) => ViewerControl.Detach();
    }

    public LogViewerWindow(
        LogEventStore store,
        SavedFilterStore? filterStore = null,
        string? title = null,
        string? endpointsSummary = null,
        AlertEngine? alertEngine = null,
        AnnotationStore? annotationStore = null,
        RemoteLevelControlStore? levelControlStore = null)
        : this()
    {
        if (!string.IsNullOrWhiteSpace(title))
            Title = title;
        ViewerControl.Attach(store, filterStore ?? new SavedFilterStore(), endpointsSummary, alertEngine, annotationStore, levelControlStore);
    }

    /// <summary>
    /// One-line embeddable helper for any WPF desktop application.
    /// </summary>
    public static LogViewerWindow ShowFor(
        LogEventStore store,
        SavedFilterStore? filterStore = null,
        string? title = null,
        string? endpointsSummary = null,
        AlertEngine? alertEngine = null,
        AnnotationStore? annotationStore = null,
        RemoteLevelControlStore? levelControlStore = null)
    {
        var win = new LogViewerWindow(store, filterStore, title, endpointsSummary, alertEngine, annotationStore, levelControlStore);
        win.Show();
        return win;
    }
}
