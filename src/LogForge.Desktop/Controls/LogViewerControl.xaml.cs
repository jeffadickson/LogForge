using System.Collections.ObjectModel;
using System.Data;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
using Path = System.IO.Path;
using Rectangle = System.Windows.Shapes.Rectangle;
using LogForge.Core.Analytics;
using LogForge.Core.Artifacts;
using LogForge.Core.Demo;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;
using LogForge.Core.Storage;
using LogForge.Core.Units;
using Microsoft.Win32;

namespace LogForge.Desktop.Controls;

public partial class LogViewerControl : UserControl
{
    private readonly ObservableCollection<LogRowItem> _rows = new();
    private readonly List<LogEvent> _allEvents = new();
    private readonly DispatcherTimer _timer;

    private LogEventStore? _store;
    private SavedFilterStore? _filterStore;
    private AlertEngine? _alertEngine;
    private AnnotationStore? _annotationStore;
    private RemoteLevelControlStore? _levelControlStore;
    private long _lastLoadedSeq;
    private long _pausedAtSeq;
    private bool _isPaused;
    private bool _isFollowing = true;
    private string? _selectedMachine;
    private string? _selectedRunId;
    private LogArtifact? _currentScreenshot;
    private LogArtifact? _currentTrace;
    private int _deltaMode; // 0=UTC, 1=DeltaPrev, 2=DeltaAnchor
    private long? _anchorSeq;
    private readonly HashSet<long> _bookmarks = new();
    private readonly List<(double X, double Y, long SeqId)> _timelinePoints = new();
    private PipeQueryResult? _lastPipeResult;

    public LogViewerControl()
    {
        InitializeComponent();
        EventsGrid.ItemsSource = _rows;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        _timer.Tick += OnPollTick;
    }

    public void Attach(
        LogEventStore store,
        SavedFilterStore filterStore,
        string? endpointsSummary = null,
        AlertEngine? alertEngine = null,
        AnnotationStore? annotationStore = null,
        RemoteLevelControlStore? levelControlStore = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _filterStore = filterStore ?? throw new ArgumentNullException(nameof(filterStore));
        _alertEngine = alertEngine ?? new AlertEngine();
        _annotationStore = annotationStore ?? new AnnotationStore();
        _levelControlStore = levelControlStore ?? new RemoteLevelControlStore();
        FooterEndpoints.Text = endpointsSummary ?? string.Empty;

        ReloadSavedFilters();
        _allEvents.Clear();
        _allEvents.AddRange(_store.GetSnapshot());
        _lastLoadedSeq = _allEvents.Count > 0 ? _allEvents[^1].SequenceId : _store.LatestSequenceId;

        RefreshMachineTree();
        RebuildVisibleRows();
        RefreshAlertsAndControl();
        _timer.Start();
    }

    public void Detach() => _timer.Stop();

    private void OnPollTick(object? sender, EventArgs e)
    {
        if (_store is null) return;

        if (_isPaused)
        {
            int buffered = _store.CountAfter(_pausedAtSeq);
            StatusBadgeText.Text = $"PAUSED (+{buffered} buffered)";
            PauseToggle.Content = $"Resume (+{buffered})";
            return;
        }

        var incoming = _store.GetEventsAfter(_lastLoadedSeq);
        if (incoming.Count == 0) return;

        _allEvents.AddRange(incoming);
        _lastLoadedSeq = incoming[^1].SequenceId;

        var filter = BuildCurrentFilter();
        foreach (var evt in incoming)
        {
            if (LogQueryEvaluator.Matches(evt, filter))
            {
                var prevTs = _rows.Count > 0 ? _rows[^1].Event.TimestampUtc : (DateTimeOffset?)null;
                _rows.Add(CreateRowItem(evt, prevTs));
            }
        }

        RefreshMachineTree();
        UpdateCounts();

        if (_isFollowing && _rows.Count > 0)
        {
            EventsGrid.ScrollIntoView(_rows[^1]);
        }
    }

    private LogFilter BuildCurrentFilter()
    {
        var levels = new HashSet<LogSeverity>();
        if (ChkTrace.IsChecked == true) levels.Add(LogSeverity.Trace);
        if (ChkDebug.IsChecked == true) levels.Add(LogSeverity.Debug);
        if (ChkInfo.IsChecked == true) levels.Add(LogSeverity.Info);
        if (ChkWarn.IsChecked == true) levels.Add(LogSeverity.Warn);
        if (ChkError.IsChecked == true) levels.Add(LogSeverity.Error);
        if (ChkFatal.IsChecked == true) levels.Add(LogSeverity.Fatal);

        var groupTag = (GroupCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        var groupBy = Enum.TryParse<GroupByMode>(groupTag, out var g) ? g : GroupByMode.None;

        return new LogFilter
        {
            Levels = levels,
            Machine = _selectedMachine,
            RunId = _selectedRunId,
            SearchQuery = string.IsNullOrWhiteSpace(QueryBox.Text) ? null : QueryBox.Text,
            OnlyWithArtifacts = ChkArtifacts.IsChecked == true,
            GroupBy = groupBy
        };
    }

    private void RebuildVisibleRows()
    {
        var filter = BuildCurrentFilter();
        var filtered = LogQueryEvaluator.Filter(_allEvents, filter);

        IEnumerable<LogEvent> ordered = filter.GroupBy == GroupByMode.None
            ? filtered
            : filtered.OrderBy(e => LogGrouping.GetGroupKey(e, filter.GroupBy), StringComparer.OrdinalIgnoreCase)
                      .ThenBy(e => e.SequenceId);

        _rows.Clear();
        DateTimeOffset? prevTs = null;
        foreach (var evt in ordered)
        {
            _rows.Add(CreateRowItem(evt, prevTs));
            prevTs = evt.TimestampUtc;
        }

        UpdateCounts();
        if (_isFollowing && !_isPaused && _rows.Count > 0)
            EventsGrid.ScrollIntoView(_rows[^1]);
    }

    private LogRowItem CreateRowItem(LogEvent evt, DateTimeOffset? prevTs)
    {
        string timeText = _deltaMode switch
        {
            1 when prevTs.HasValue => FormatDelta((evt.TimestampUtc - prevTs.Value).TotalMilliseconds),
            2 when _anchorSeq.HasValue => FormatDeltaFromAnchor(evt.TimestampUtc),
            _ => evt.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)
        };
        if (_bookmarks.Contains(evt.SequenceId))
            timeText = "★ " + timeText;
        Brush? highlight = null;
        if (_annotationStore is not null)
        {
            foreach (var rule in _annotationStore.GetColorRules())
            {
                if (!string.IsNullOrWhiteSpace(rule.Query) &&
                    LogQueryEvaluator.Matches(evt, new LogFilter { SearchQuery = rule.Query }))
                {
                    try
                    {
                        var col = (Color)ColorConverter.ConvertFromString(rule.ColorHex);
                        var br = new SolidColorBrush(col);
                        br.Freeze();
                        highlight = br;
                    }
                    catch { }
                    break;
                }
            }
        }
        return new LogRowItem(evt, timeText, highlight);
    }

    private string FormatDeltaFromAnchor(DateTimeOffset ts)
    {
        var anchor = _allEvents.FirstOrDefault(e => e.SequenceId == _anchorSeq);
        return anchor is null
            ? ts.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture)
            : FormatDelta((ts - anchor.TimestampUtc).TotalMilliseconds);
    }

    private static string FormatDelta(double ms)
    {
        string sign = ms >= 0 ? "+" : "-";
        double abs = Math.Abs(ms);
        if (abs < 1000) return $"{sign}{abs:F1}ms";
        if (abs < 60_000) return $"{sign}{abs / 1000.0:F2}s";
        return $"{sign}{abs / 60_000.0:F2}m";
    }

    private void UpdateCounts()
    {
        CountsText.Text = $"{_rows.Count} / {_allEvents.Count} events";
        var filteredEvents = _rows.Select(r => r.Event).ToList();
        var metrics = LogGrouping.ComputeMetrics(filteredEvents);
        double errPct = filteredEvents.Count > 0
            ? 100.0 * (metrics.LevelCounts.GetValueOrDefault("Error") + metrics.LevelCounts.GetValueOrDefault("Fatal")) / filteredEvents.Count
            : 0.0;
        ErrorRateText.Text = $"{errPct:F1}% err";
        P95Text.Text = metrics.P95ElapsedMs > 0 ? $"P95 {metrics.P95ElapsedMs:F0}ms" : "P95 -";
        RenderSparkline(filteredEvents);

        var wf = WaterfallAnalyzer.BuildWaterfall(filteredEvents, _selectedRunId);
        WaterfallSummaryText.Text = wf.Bars.Count > 0
            ? $"Run: {wf.RunId ?? "*"} | Total: {wf.TotalDurationMs:F1} ms | Bars: {wf.Bars.Count} | Dead-air Gaps: {wf.Gaps.Count}"
            : "No timed stages found for current selection.";
        WaterfallGrid.ItemsSource = wf.Bars;
        SyncRunDiffCombos(wf.AvailableRuns);
        PatternsGrid.ItemsSource = DrainPatternMiner.Mine(filteredEvents, 50);
        SyncTimelineMetrics(filteredEvents);
        RenderTimeline(filteredEvents);
        RenderFilmstrip(filteredEvents);
        RefreshAlertsAndControl();
    }

    private void OnSparklineSizeChanged(object sender, SizeChangedEventArgs e) =>
        RenderSparkline(_rows.Select(r => r.Event).ToList());

    private void RenderSparkline(IReadOnlyList<LogEvent> filtered)
    {
        SparklineCanvas.Children.Clear();
        double w = SparklineCanvas.ActualWidth;
        double h = SparklineCanvas.ActualHeight;
        if (w < 20 || h < 6) return;

        const int buckets = 40;
        var counts = new (int Inf, int Wrn, int Err)[buckets];
        if (filtered.Count > 0)
        {
            long minT = filtered[0].TimestampUtc.ToUnixTimeMilliseconds();
            long maxT = filtered[^1].TimestampUtc.ToUnixTimeMilliseconds();
            long span = Math.Max(1, maxT - minT);
            for (int i = 0; i < filtered.Count; i++)
            {
                long t = filtered[i].TimestampUtc.ToUnixTimeMilliseconds();
                int b = span <= 1
                    ? (i * buckets) / Math.Max(1, filtered.Count)
                    : (int)(((t - minT) * (buckets - 1)) / span);
                b = Math.Clamp(b, 0, buckets - 1);
                var lvl = filtered[i].Level;
                if (lvl is LogSeverity.Error or LogSeverity.Fatal) counts[b].Err++;
                else if (lvl == LogSeverity.Warn) counts[b].Wrn++;
                else counts[b].Inf++;
            }
        }

        int maxTot = Math.Max(1, counts.Max(c => c.Inf + c.Wrn + c.Err));
        double bw = w / buckets;
        double barW = Math.Max(1.0, bw - 2.0);
        for (int i = 0; i < buckets; i++)
        {
            var c = counts[i];
            int tot = c.Inf + c.Wrn + c.Err;
            double x = i * bw + 1.0;
            if (tot == 0)
            {
                var emptyRect = new Rectangle { Width = barW, Height = 1.5, Fill = new SolidColorBrush(Color.FromRgb(51, 65, 85)) };
                Canvas.SetLeft(emptyRect, x);
                Canvas.SetTop(emptyRect, h - 2);
                SparklineCanvas.Children.Add(emptyRect);
                continue;
            }

            double y = h;
            void AddBar(int n, Color col)
            {
                if (n <= 0) return;
                double bh = (n / (double)maxTot) * (h - 2);
                y -= bh;
                var rect = new Rectangle { Width = barW, Height = Math.Max(1.0, bh), Fill = new SolidColorBrush(col), RadiusX = 1, RadiusY = 1 };
                Canvas.SetLeft(rect, x);
                Canvas.SetTop(rect, Math.Max(0, y));
                SparklineCanvas.Children.Add(rect);
            }

            AddBar(c.Inf, Color.FromRgb(52, 211, 153));
            AddBar(c.Wrn, Color.FromRgb(251, 191, 36));
            AddBar(c.Err, Color.FromRgb(248, 113, 113));
        }
    }

    private void RefreshMachineTree()
    {
        var tree = LogGrouping.BuildMachineRunTree(_allEvents);
        MachineTree.Items.Clear();

        var root = new TreeViewItem
        {
            Header = $"All Events ({_allEvents.Count})",
            Tag = (Machine: (string?)null, RunId: (string?)null),
            Foreground = Brushes.WhiteSmoke,
            IsExpanded = true
        };
        MachineTree.Items.Add(root);

        foreach (var m in tree)
        {
            var mItem = new TreeViewItem
            {
                Header = m.ErrorCount > 0 ? $"{m.Machine} ({m.EventCount}, {m.ErrorCount} err)" : $"{m.Machine} ({m.EventCount})",
                Tag = (Machine: (string?)m.Machine, RunId: (string?)null),
                Foreground = m.ErrorCount > 0 ? Brushes.LightCoral : Brushes.LightSkyBlue,
                IsExpanded = true
            };
            foreach (var r in m.Runs)
            {
                mItem.Items.Add(new TreeViewItem
                {
                    Header = r.ErrorCount > 0 ? $"{r.Key} ({r.EventCount}, {r.ErrorCount} err)" : $"{r.Key} ({r.EventCount})",
                    Tag = (Machine: (string?)m.Machine, RunId: r.RunId),
                    Foreground = Brushes.Gainsboro
                });
            }
            root.Items.Add(mItem);
        }
    }

    private void ReloadSavedFilters()
    {
        if (_filterStore is null) return;
        SavedFilterCombo.ItemsSource = _filterStore.GetAll();
    }

    private void OnFollowChanged(object sender, RoutedEventArgs e)
    {
        _isFollowing = FollowToggle.IsChecked == true;
        FollowToggle.Content = _isFollowing ? "Follow: ON" : "Follow: OFF";
        if (_isFollowing && !_isPaused && _rows.Count > 0)
            EventsGrid.ScrollIntoView(_rows[^1]);
    }

    private void OnPauseChanged(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        _isPaused = PauseToggle.IsChecked == true;
        if (_isPaused)
        {
            _pausedAtSeq = _lastLoadedSeq;
            StatusBadge.Background = new SolidColorBrush(Color.FromRgb(120, 53, 15));
            StatusBadgeText.Foreground = new SolidColorBrush(Color.FromRgb(253, 230, 138));
            StatusBadgeText.Text = "PAUSED (+0 buffered)";
            PauseToggle.Content = "Resume (+0)";
        }
        else
        {
            StatusBadge.Background = new SolidColorBrush(Color.FromRgb(6, 78, 59));
            StatusBadgeText.Foreground = new SolidColorBrush(Color.FromRgb(110, 231, 183));
            StatusBadgeText.Text = "LIVE";
            PauseToggle.Content = "Pause";
            OnPollTick(this, EventArgs.Empty);
        }
    }

    private void OnFilterUiChanged(object sender, RoutedEventArgs e) => RebuildVisibleRows();
    private void OnQueryTextChanged(object sender, TextChangedEventArgs e) => RebuildVisibleRows();
    private void OnGroupComboChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) RebuildVisibleRows();
    }

    private void OnTreeSelected(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (e.NewValue is TreeViewItem item && item.Tag is ValueTuple<string?, string?> sel)
        {
            _selectedMachine = sel.Item1;
            _selectedRunId = sel.Item2;
            RebuildVisibleRows();
        }
    }

    private void OnEventSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row)
        {
            InspectorMessage.Text = string.Empty;
            InspectorSummaryBox.Text = string.Empty;
            RawJsonBox.Text = string.Empty;
            PropsGrid.ItemsSource = null;
            ScreenshotPreview.Source = null;
            NoPreviewText.Visibility = Visibility.Visible;
            BtnOpenScreenshot.IsEnabled = false;
            BtnOpenTrace.IsEnabled = false;
            return;
        }

        var evt = row.Event;
        var ann = _annotationStore?.GetAnnotations().FirstOrDefault(a => a.SequenceId == evt.SequenceId);
        EventNoteBox.Text = ann?.Note ?? string.Empty;
        InspectorMessage.Text = string.IsNullOrWhiteSpace(evt.Exception)
            ? evt.Message
            : $"{evt.Message}\n\n--- Exception ---\n{evt.Exception}";

        RawJsonBox.Text = JsonSerializer.Serialize(evt, new JsonSerializerOptions(LogEventSerializer.JsonOptions) { WriteIndented = true });

        var summary = new StringBuilder();
        summary.AppendLine($"Machine / Run : {evt.Machine} / {evt.RunId ?? "-"}");
        summary.AppendLine($"Stage / ms    : {evt.Stage ?? "-"} / {(evt.ElapsedMs.HasValue ? $"{evt.ElapsedMs.Value:F2} ms" : "-")}");
        foreach (var kv in evt.Properties)
        {
            if (SharpUnitsSupport.TryExtractQuantity(kv.Value, out var q) && q is not null)
            {
                string unc = q.StandardUncertainty.HasValue ? $" ±{q.StandardUncertainty.Value:G}" : string.Empty;
                string unit = string.IsNullOrWhiteSpace(q.DisplayUnit) ? "SI" : q.DisplayUnit;
                summary.AppendLine($"[SharpUnits] {kv.Key} = {q.SiValue:G} {unit}{unc} ({q.Kind})");
            }
        }
        InspectorSummaryBox.Text = summary.ToString().TrimEnd();

        var props = new List<KeyValuePair<string, string>>
        {
            new("SequenceId", evt.SequenceId.ToString(CultureInfo.InvariantCulture)),
            new("TimestampUtc", evt.TimestampUtc.ToString("O")),
            new("Level", evt.Level.ToString()),
            new("Machine", evt.Machine),
            new("RunId", evt.RunId ?? ""),
            new("Stage", evt.Stage ?? ""),
            new("ElapsedMs", evt.ElapsedMs?.ToString("F2", CultureInfo.InvariantCulture) ?? "")
        };
        foreach (var kv in evt.Properties)
        {
            if (SharpUnitsSupport.TryExtractQuantity(kv.Value, out var q) && q is not null)
            {
                string unc = q.StandardUncertainty.HasValue ? $" ±{q.StandardUncertainty.Value:G}" : string.Empty;
                string unit = string.IsNullOrWhiteSpace(q.DisplayUnit) ? "SI" : q.DisplayUnit;
                props.Add(new KeyValuePair<string, string>(kv.Key, $"{q.SiValue:G} {unit}{unc} ({q.Kind})"));
            }
            else
            {
                props.Add(new KeyValuePair<string, string>(kv.Key, Convert.ToString(kv.Value, CultureInfo.InvariantCulture) ?? ""));
            }
        }
        PropsGrid.ItemsSource = props;

        _currentScreenshot = evt.Artifacts.FirstOrDefault(a => a.Kind == LogArtifact.KindScreenshot);
        _currentTrace = evt.Artifacts.FirstOrDefault(a => a.Kind == LogArtifact.KindPlaywrightTrace);
        BtnOpenScreenshot.IsEnabled = _currentScreenshot is not null;
        BtnOpenTrace.IsEnabled = _currentTrace is not null;

        if (_currentScreenshot is not null && File.Exists(_currentScreenshot.Path))
        {
            try
            {
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.UriSource = new Uri(Path.GetFullPath(_currentScreenshot.Path));
                bmp.EndInit();
                bmp.Freeze();
                ScreenshotPreview.Source = bmp;
                NoPreviewText.Visibility = Visibility.Collapsed;
            }
            catch
            {
                ScreenshotPreview.Source = null;
                NoPreviewText.Visibility = Visibility.Visible;
            }
        }
        else
        {
            ScreenshotPreview.Source = null;
            NoPreviewText.Visibility = Visibility.Visible;
        }
    }

    private void OnOpenScreenshotClick(object sender, RoutedEventArgs e)
    {
        if (_currentScreenshot is null) return;
        var res = ArtifactOpener.Open(_currentScreenshot);
        FooterStatus.Text = res.Message;
    }

    private void OnOpenTraceClick(object sender, RoutedEventArgs e)
    {
        if (_currentTrace is null) return;
        var res = ArtifactOpener.Open(_currentTrace);
        FooterStatus.Text = res.Message;
    }

    private void OnCopyJsonClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(RawJsonBox.Text)) return;
        Clipboard.SetText(RawJsonBox.Text);
        FooterStatus.Text = "Copied raw event JSON to clipboard";
    }

    private void OnDemoClick(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        DemoDataGenerator.EmitDemoBurst(_store);
        FooterStatus.Text = "Emitted LiveBarn demo events + PNG & Playwright trace";
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        _store?.Clear();
        _allEvents.Clear();
        _rows.Clear();
        RefreshMachineTree();
        UpdateCounts();
        FooterStatus.Text = "Cleared log buffer";
    }

    private async void OnOpenFileClick(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        var dlg = new OpenFileDialog { Filter = "Log files (*.ndjson;*.log;*.xml;*.json)|*.ndjson;*.log;*.xml;*.json|All files|*.*" };
        if (dlg.ShowDialog() == true)
        {
            await using var fs = File.OpenRead(dlg.FileName);
            int count = await _store.ImportNdjsonAsync(fs);
            FooterStatus.Text = $"Imported {count} events from {Path.GetFileName(dlg.FileName)}";
        }
    }

    private async void OnExportClick(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        var dlg = new SaveFileDialog { Filter = "NDJSON (*.ndjson)|*.ndjson", FileName = "logforge-export.ndjson" };
        if (dlg.ShowDialog() == true)
        {
            await using var fs = File.Create(dlg.FileName);
            await _store.ExportNdjsonAsync(fs, BuildCurrentFilter());
            FooterStatus.Text = $"Exported to {dlg.FileName}";
        }
    }

    private void OnDeltaModeClick(object sender, RoutedEventArgs e)
    {
        _deltaMode = (_deltaMode + 1) % 3;
        BtnDeltaMode.Content = _deltaMode switch { 1 => "Time: Δprev", 2 => "Time: Δanchor", _ => "Time: UTC" };
        RebuildVisibleRows();
    }

    private void OnToggleBookmarkClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row) return;
        bool nowBookmarked;
        if (!_bookmarks.Remove(row.SequenceId))
        {
            _bookmarks.Add(row.SequenceId);
            _anchorSeq = row.SequenceId;
            nowBookmarked = true;
            FooterStatus.Text = $"Bookmarked #{row.SequenceId} (set as Δanchor)";
        }
        else
        {
            nowBookmarked = false;
            FooterStatus.Text = $"Removed bookmark #{row.SequenceId}";
        }
        _annotationStore?.UpsertAnnotation(row.SequenceId, nowBookmarked, EventNoteBox.Text);
        RebuildVisibleRows();
    }

    private void OnSaveNoteClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row || _annotationStore is null) return;
        _annotationStore.UpsertAnnotation(row.SequenceId, _bookmarks.Contains(row.SequenceId), EventNoteBox.Text);
        FooterStatus.Text = $"Saved triage note on #{row.SequenceId}";
    }

    private void OnCtxFilterRunClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row || string.IsNullOrWhiteSpace(row.Event.RunId)) return;
        _selectedRunId = row.Event.RunId;
        RebuildVisibleRows();
        FooterStatus.Text = $"Filtered to RunId={_selectedRunId}";
    }

    private void OnCtxFilterStageClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row || string.IsNullOrWhiteSpace(row.Event.Stage)) return;
        AppendQueryToken($"Stage={row.Event.Stage}");
    }

    private void OnCtxExcludeLoggerClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row || string.IsNullOrWhiteSpace(row.Event.Logger)) return;
        AppendQueryToken($"-Logger={row.Event.Logger}");
    }

    private void OnCtxSetAnchorClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row) return;
        _anchorSeq = row.SequenceId;
        _deltaMode = 2;
        BtnDeltaMode.Content = "Time: Δanchor";
        RebuildVisibleRows();
        FooterStatus.Text = $"Set Δanchor to #{row.SequenceId}";
    }

    private void OnCtxCopyMessageClick(object sender, RoutedEventArgs e)
    {
        if (EventsGrid.SelectedItem is not LogRowItem row) return;
        Clipboard.SetText(row.Message);
        FooterStatus.Text = $"Copied message from #{row.SequenceId}";
    }

    private void AppendQueryToken(string token)
    {
        var cur = QueryBox.Text?.Trim() ?? string.Empty;
        QueryBox.Text = string.IsNullOrEmpty(cur) ? token : $"{cur} {token}";
    }

    private void OnExportBundleClick(object sender, RoutedEventArgs e)
    {
        if (_store is null) return;
        var dlg = new SaveFileDialog { Filter = "LogForge Incident Bundle (*.lfpack)|*.lfpack", FileName = "logforge-incident.lfpack" };
        if (dlg.ShowDialog() == true)
        {
            using var fs = File.Create(dlg.FileName);
            var res = IncidentBundleExporter.ExportToStream(fs, _store.GetSnapshot(), BuildCurrentFilter(), engineName: ".NET 11 Desktop");
            FooterStatus.Text = $"Exported .lfpack ({res.EventCount} events, {res.BundledArtifacts} artifacts)";
        }
    }

    private void OnSavedFilterSelected(object sender, SelectionChangedEventArgs e)
    {
        if (SavedFilterCombo.SelectedItem is not SavedFilter sf) return;
        var f = sf.ToLogFilter();
        var lvls = f.Levels ?? new HashSet<LogSeverity>(Enum.GetValues<LogSeverity>());
        ChkTrace.IsChecked = lvls.Contains(LogSeverity.Trace);
        ChkDebug.IsChecked = lvls.Contains(LogSeverity.Debug);
        ChkInfo.IsChecked = lvls.Contains(LogSeverity.Info);
        ChkWarn.IsChecked = lvls.Contains(LogSeverity.Warn);
        ChkError.IsChecked = lvls.Contains(LogSeverity.Error);
        ChkFatal.IsChecked = lvls.Contains(LogSeverity.Fatal);
        ChkArtifacts.IsChecked = f.OnlyWithArtifacts;
        QueryBox.Text = f.SearchQuery ?? (f.MinElapsedMs.HasValue ? $"ElapsedMs>={f.MinElapsedMs.Value}" : "");
        _selectedMachine = f.Machine;
        _selectedRunId = f.RunId;
        RebuildVisibleRows();
    }

    private void OnSaveFilterClick(object sender, RoutedEventArgs e)
    {
        if (_filterStore is null) return;
        var name = string.IsNullOrWhiteSpace(QueryBox.Text) ? $"Filter-{DateTime.Now:HHmmss}" : $"Q: {QueryBox.Text.Trim()}";
        var saved = SavedFilter.FromLogFilter(name, BuildCurrentFilter(), "Saved from LogForge Desktop");
        _filterStore.Save(saved);
        ReloadSavedFilters();
        FooterStatus.Text = $"Saved filter '{name}'";
    }

    private void OnDeleteFilterClick(object sender, RoutedEventArgs e)
    {
        if (_filterStore is null || SavedFilterCombo.SelectedItem is not SavedFilter sf) return;
        _filterStore.Delete(sf.Name);
        ReloadSavedFilters();
        FooterStatus.Text = $"Deleted filter '{sf.Name}'";
    }

    // --- Flagship v2: Run-vs-Run Diff ---
    private void SyncRunDiffCombos(IReadOnlyList<string> runs)
    {
        var prevBase = DiffBaselineCombo.SelectedItem as string;
        var prevTgt = DiffTargetCombo.SelectedItem as string;
        DiffBaselineCombo.ItemsSource = runs;
        DiffTargetCombo.ItemsSource = runs;
        if (runs.Count > 0)
        {
            DiffBaselineCombo.SelectedItem = prevBase is not null && runs.Contains(prevBase) ? prevBase : runs[^1];
            DiffTargetCombo.SelectedItem = prevTgt is not null && runs.Contains(prevTgt) ? prevTgt : runs[0];
        }
    }

    private void OnRunDiffClick(object sender, RoutedEventArgs e)
    {
        var baseRun = DiffBaselineCombo.SelectedItem as string;
        var targetRun = DiffTargetCombo.SelectedItem as string;
        if (string.IsNullOrWhiteSpace(baseRun) || string.IsNullOrWhiteSpace(targetRun))
        {
            RunDiffSummaryText.Text = "Select both a baseline and target RunId.";
            return;
        }
        var diff = WaterfallAnalyzer.DiffRuns(_allEvents, baseRun, targetRun);
        RunDiffGrid.ItemsSource = diff.Stages;
        RunDiffSummaryText.Text = $"Diff {diff.BaselineRunId} -> {diff.TargetRunId} | Total Δ: {diff.TotalDeltaMs:+0.0;-0.0;0.0} ms ({diff.Stages.Count} stages)";
    }

    // --- Flagship v2: Synchronized Timeline + SharpUnits Plot + PNG Filmstrip ---
    private void SyncTimelineMetrics(IReadOnlyList<LogEvent> events)
    {
        var metrics = new List<string> { "ElapsedMs" };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ElapsedMs" };
        foreach (var evt in events)
        {
            foreach (var kv in evt.Properties)
            {
                if (seen.Contains(kv.Key)) continue;
                if (SharpUnitsSupport.TryExtractQuantity(kv.Value, out _) || kv.Value is int or long or double or float or decimal)
                {
                    seen.Add(kv.Key);
                    metrics.Add(kv.Key);
                }
            }
        }
        var current = TimelineMetricCombo.SelectedItem as string;
        TimelineMetricCombo.ItemsSource = metrics;
        TimelineMetricCombo.SelectedItem = current is not null && metrics.Contains(current) ? current : metrics[0];
    }

    private void OnTimelineMetricChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) RenderTimeline(_rows.Select(r => r.Event).ToList());
    }

    private void OnTimelineRefreshClick(object sender, RoutedEventArgs e)
    {
        var evts = _rows.Select(r => r.Event).ToList();
        RenderTimeline(evts);
        RenderFilmstrip(evts);
    }

    private void OnTimelineSizeChanged(object sender, SizeChangedEventArgs e) =>
        RenderTimeline(_rows.Select(r => r.Event).ToList());

    private void RenderTimeline(IReadOnlyList<LogEvent> events)
    {
        TimelineCanvas.Children.Clear();
        _timelinePoints.Clear();
        double w = TimelineCanvas.ActualWidth;
        double h = TimelineCanvas.ActualHeight;
        if (w < 40 || h < 30 || events.Count == 0) return;

        string metric = TimelineMetricCombo.SelectedItem as string ?? "ElapsedMs";
        var pts = new List<(LogEvent Evt, double Val)>();
        foreach (var evt in events)
        {
            if (TryExtractMetricValue(evt, metric, out double val))
                pts.Add((evt, val));
        }

        if (pts.Count == 0)
        {
            TimelineSummaryText.Text = $"No numeric or SharpUnits samples for '{metric}'.";
            return;
        }

        double minV = pts.Min(p => p.Val);
        double maxV = pts.Max(p => p.Val);
        if (Math.Abs(maxV - minV) < 1e-9) { minV -= 1; maxV += 1; }

        long minT = pts[0].Evt.TimestampUtc.ToUnixTimeMilliseconds();
        long maxT = pts[^1].Evt.TimestampUtc.ToUnixTimeMilliseconds();
        long spanT = Math.Max(1, maxT - minT);

        const double padL = 16, padR = 16, padT = 12, padB = 14;
        double plotW = Math.Max(10, w - padL - padR);
        double plotH = Math.Max(10, h - padT - padB);

        var line = new Polyline
        {
            Stroke = new SolidColorBrush(Color.FromRgb(56, 189, 248)),
            StrokeThickness = 1.6
        };

        for (int i = 0; i < pts.Count; i++)
        {
            var (evt, val) = pts[i];
            double fracX = spanT <= 1 ? (pts.Count == 1 ? 0.5 : i / (double)(pts.Count - 1)) : (evt.TimestampUtc.ToUnixTimeMilliseconds() - minT) / (double)spanT;
            double fracY = (val - minV) / (maxV - minV);
            double x = padL + fracX * plotW;
            double y = padT + (1.0 - fracY) * plotH;
            line.Points.Add(new Point(x, y));
            _timelinePoints.Add((x, y, evt.SequenceId));
        }
        TimelineCanvas.Children.Add(line);

        foreach (var (x, y, seqId) in _timelinePoints)
        {
            var evt = pts.First(p => p.Evt.SequenceId == seqId).Evt;
            var dotColor = evt.Level is LogSeverity.Error or LogSeverity.Fatal
                ? Color.FromRgb(248, 113, 113)
                : evt.Level == LogSeverity.Warn ? Color.FromRgb(251, 191, 36) : Color.FromRgb(125, 211, 252);
            var dot = new Ellipse
            {
                Width = 6,
                Height = 6,
                Fill = new SolidColorBrush(dotColor),
                ToolTip = $"#{evt.SequenceId} {metric}={pts.First(p => p.Evt.SequenceId == seqId).Val:G4} | {evt.Message}"
            };
            Canvas.SetLeft(dot, x - 3);
            Canvas.SetTop(dot, y - 3);
            TimelineCanvas.Children.Add(dot);
        }

        TimelineSummaryText.Text = $"{metric}: {pts.Count} pts | min={minV:G4} max={maxV:G4} (click plot or thumbnail to select)";
    }

    private void OnTimelineCanvasClick(object sender, MouseButtonEventArgs e)
    {
        if (_timelinePoints.Count == 0) return;
        var pos = e.GetPosition(TimelineCanvas);
        var nearest = _timelinePoints.MinBy(p => Math.Pow(p.X - pos.X, 2) + Math.Pow(p.Y - pos.Y, 2));
        JumpToSequence(nearest.SeqId);
    }

    private void RenderFilmstrip(IReadOnlyList<LogEvent> events)
    {
        FilmstripPanel.Children.Clear();
        int shown = 0;
        foreach (var evt in events)
        {
            var shot = evt.Artifacts.FirstOrDefault(a => a.Kind == LogArtifact.KindScreenshot && File.Exists(a.Path));
            if (shot is null) continue;
            if (++shown > 30) break;

            try
            {
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.DecodePixelWidth = 100;
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.UriSource = new Uri(System.IO.Path.GetFullPath(shot.Path));
                bmp.EndInit();
                bmp.Freeze();

                var stack = new StackPanel { Orientation = Orientation.Vertical, Margin = new Thickness(4, 2, 4, 2) };
                stack.Children.Add(new Image { Source = bmp, Width = 88, Height = 52, Stretch = Stretch.UniformToFill });
                stack.Children.Add(new TextBlock
                {
                    Text = $"#{evt.SequenceId} {evt.Stage ?? evt.Level.ToShortTag()}",
                    FontSize = 10,
                    FontFamily = new FontFamily("Consolas"),
                    Foreground = new SolidColorBrush(Color.FromRgb(148, 163, 184)),
                    HorizontalAlignment = HorizontalAlignment.Center
                });

                var btn = new Button
                {
                    Content = stack,
                    Padding = new Thickness(3),
                    Background = new SolidColorBrush(Color.FromRgb(15, 23, 42)),
                    BorderBrush = new SolidColorBrush(Color.FromRgb(51, 65, 85)),
                    Tag = evt.SequenceId,
                    ToolTip = $"{evt.TimestampUtc:HH:mm:ss.fff} — {evt.Message}"
                };
                btn.Click += (_, _) => JumpToSequence(evt.SequenceId);
                FilmstripPanel.Children.Add(btn);
            }
            catch { }
        }

        if (shown == 0)
        {
            FilmstripPanel.Children.Add(new TextBlock
            {
                Text = "No PNG screenshots attached in current view. Click 'Emit Demo' to see synchronized filmstrip.",
                Foreground = new SolidColorBrush(Color.FromRgb(100, 116, 139)),
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11,
                Margin = new Thickness(8, 0, 0, 0)
            });
        }
    }

    private static bool TryExtractMetricValue(LogEvent evt, string metric, out double val)
    {
        if (metric.Equals("ElapsedMs", StringComparison.OrdinalIgnoreCase))
        {
            if (evt.ElapsedMs.HasValue) { val = evt.ElapsedMs.Value; return true; }
            val = 0; return false;
        }
        if (evt.Properties.TryGetValue(metric, out var raw))
        {
            if (SharpUnitsSupport.TryExtractQuantity(raw, out var q) && q is not null)
            {
                val = q.SiValue;
                return true;
            }
            if (raw is int i) { val = i; return true; }
            if (raw is long l) { val = l; return true; }
            if (raw is double d) { val = d; return true; }
            if (raw is float f) { val = f; return true; }
            if (raw is decimal m) { val = (double)m; return true; }
        }
        val = 0;
        return false;
    }

    private void JumpToSequence(long seqId)
    {
        var match = _rows.FirstOrDefault(r => r.SequenceId == seqId);
        if (match is null) return;
        EventsGrid.SelectedItem = match;
        EventsGrid.ScrollIntoView(match);
        FooterStatus.Text = $"Selected event #{seqId}";
    }

    // --- Flagship v2: BubbleUp Root-Cause Divergence ---
    private void OnBubbleUpAnalyzeClick(object sender, RoutedEventArgs e)
    {
        var anomalyFilter = new LogFilter { SearchQuery = BubbleUpQueryBox.Text };
        var report = BubbleUpAnalyzer.Analyze(_allEvents, anomalyFilter);
        var flat = new List<BubbleUpRowItem>();
        foreach (var dim in report.Dimensions)
        {
            foreach (var d in dim.TopDeltas.Take(3))
            {
                flat.Add(new BubbleUpRowItem(dim.Field, d.Value, d.SelectionPct, d.BaselinePct, d.DeltaPct, dim.DivergenceScore));
            }
        }
        BubbleUpGrid.ItemsSource = flat;
        BubbleUpSummaryText.Text = $"Selection: {report.SelectionCount} events vs Baseline: {report.BaselineCount} events | {report.Dimensions.Count} ranked dimensions";
    }

    // --- Flagship v2: Pipe Analytics & SVG-Style Chart ---
    private void OnAnalyticsRunClick(object sender, RoutedEventArgs e) => ExecuteAnalyticsPipe();
    private void OnAnalyticsPresetStageClick(object sender, RoutedEventArgs e)
    {
        AnalyticsQueryBox.Text = "| stats count(), avg(ElapsedMs), p95(ElapsedMs) by Stage | sort count desc";
        ExecuteAnalyticsPipe();
    }
    private void OnAnalyticsPresetTopClick(object sender, RoutedEventArgs e)
    {
        AnalyticsQueryBox.Text = "| top 10 Logger";
        ExecuteAnalyticsPipe();
    }
    private void OnAnalyticsPresetTimeClick(object sender, RoutedEventArgs e)
    {
        AnalyticsQueryBox.Text = "level>=warn | stats count() by time(1m)";
        ExecuteAnalyticsPipe();
    }
    private void OnAnalyticsChartSizeChanged(object sender, SizeChangedEventArgs e) => RenderAnalyticsChart();

    private void ExecuteAnalyticsPipe()
    {
        var res = PipeQueryEngine.Execute(_allEvents, AnalyticsQueryBox.Text ?? string.Empty);
        _lastPipeResult = res;
        AnalyticsSummaryText.Text = $"Matched {res.MatchedEvents} events -> {res.Rows.Count} rows (chart: {res.ChartHint})";

        var dt = new DataTable();
        foreach (var col in res.Columns)
            dt.Columns.Add(col, typeof(string));
        foreach (var row in res.Rows)
        {
            var dr = dt.NewRow();
            foreach (var col in res.Columns)
            {
                row.TryGetValue(col, out var v);
                dr[col] = v is double d ? d.ToString("G6", CultureInfo.InvariantCulture) : Convert.ToString(v, CultureInfo.InvariantCulture) ?? "";
            }
            dt.Rows.Add(dr);
        }
        AnalyticsGrid.ItemsSource = dt.DefaultView;
        RenderAnalyticsChart();
    }

    private void RenderAnalyticsChart()
    {
        AnalyticsChartCanvas.Children.Clear();
        var res = _lastPipeResult;
        double w = AnalyticsChartCanvas.ActualWidth;
        double h = AnalyticsChartCanvas.ActualHeight;
        if (res is null || res.Rows.Count == 0 || res.Columns.Count < 2 || w < 40 || h < 30) return;

        string labelCol = res.Columns[0];
        string? valueCol = res.Columns.Skip(1).FirstOrDefault(c =>
            res.Rows.Any(r => r.TryGetValue(c, out var v) && TryToDouble(v, out _)));
        if (valueCol is null) return;

        var items = new List<(string Label, double Val)>();
        foreach (var row in res.Rows.Take(24))
        {
            row.TryGetValue(labelCol, out var lObj);
            row.TryGetValue(valueCol, out var vObj);
            if (TryToDouble(vObj, out double v))
                items.Add((Convert.ToString(lObj, CultureInfo.InvariantCulture) ?? "-", v));
        }
        if (items.Count == 0) return;

        double maxV = Math.Max(1e-9, items.Max(x => x.Val));
        const double padL = 12, padR = 12, padT = 16, padB = 22;
        double plotW = Math.Max(10, w - padL - padR);
        double plotH = Math.Max(10, h - padT - padB);

        if (res.ChartHint == "line")
        {
            var poly = new Polyline { Stroke = new SolidColorBrush(Color.FromRgb(52, 211, 153)), StrokeThickness = 2 };
            for (int i = 0; i < items.Count; i++)
            {
                double x = padL + (items.Count == 1 ? plotW / 2 : i * plotW / (items.Count - 1));
                double y = padT + (1.0 - items[i].Val / maxV) * plotH;
                poly.Points.Add(new Point(x, y));
            }
            AnalyticsChartCanvas.Children.Add(poly);
        }
        else
        {
            double step = plotW / items.Count;
            double barW = Math.Max(4, step - 6);
            for (int i = 0; i < items.Count; i++)
            {
                double bh = Math.Max(2, (items[i].Val / maxV) * plotH);
                double x = padL + i * step + 3;
                double y = padT + plotH - bh;
                var rect = new Rectangle
                {
                    Width = barW,
                    Height = bh,
                    Fill = new SolidColorBrush(Color.FromRgb(56, 189, 248)),
                    RadiusX = 2,
                    RadiusY = 2,
                    ToolTip = $"{items[i].Label}: {items[i].Val:G5}"
                };
                Canvas.SetLeft(rect, x);
                Canvas.SetTop(rect, y);
                AnalyticsChartCanvas.Children.Add(rect);
            }
        }
    }

    private static bool TryToDouble(object? v, out double d)
    {
        switch (v)
        {
            case double dd: d = dd; return true;
            case int i: d = i; return true;
            case long l: d = l; return true;
            case float f: d = f; return true;
            case decimal m: d = (double)m; return true;
            case string s when double.TryParse(s, NumberStyles.Any, CultureInfo.InvariantCulture, out double p): d = p; return true;
            default: d = 0; return false;
        }
    }

    // --- Flagship v2: Alerts & Remote Level Control ---
    private void RefreshAlertsAndControl()
    {
        if (_alertEngine is not null)
        {
            AlertRulesGrid.ItemsSource = _alertEngine.GetRules();
            AlertHistoryGrid.ItemsSource = _alertEngine.GetHistory(50);
        }
        if (_levelControlStore is not null)
        {
            var snap = _levelControlStore.GetSnapshot();
            RemoteVersionText.Text = $"v{snap.Version} ({snap.UpdatedUtc:HH:mm:ss})";
            RemoteSpecsGrid.ItemsSource = snap.ApplicationSpecs.ToList();
        }
        if (_annotationStore is not null)
        {
            ColorRulesGrid.ItemsSource = _annotationStore.GetColorRules();
        }
    }

    private void OnAddColorRuleClick(object sender, RoutedEventArgs e)
    {
        if (_annotationStore is null) return;
        var rule = new ColorRule(
            Id: string.Empty,
            Name: string.IsNullOrWhiteSpace(ColorRuleNameBox.Text) ? "Highlight" : ColorRuleNameBox.Text.Trim(),
            Query: string.IsNullOrWhiteSpace(ColorRuleQueryBox.Text) ? "level>=warn" : ColorRuleQueryBox.Text.Trim(),
            ColorHex: string.IsNullOrWhiteSpace(ColorRuleHexBox.Text) ? "#3B1D2E" : ColorRuleHexBox.Text.Trim());
        _annotationStore.UpsertColorRule(rule);
        RefreshAlertsAndControl();
        RebuildVisibleRows();
        FooterStatus.Text = $"Added color rule '{rule.Name}'";
    }

    private void OnDeleteColorRuleClick(object sender, RoutedEventArgs e)
    {
        if (_annotationStore is null || ColorRulesGrid.SelectedItem is not ColorRule rule) return;
        _annotationStore.DeleteColorRule(rule.Id);
        RefreshAlertsAndControl();
        RebuildVisibleRows();
        FooterStatus.Text = $"Deleted color rule '{rule.Name}'";
    }

    private void OnAddAlertRuleClick(object sender, RoutedEventArgs e)
    {
        if (_alertEngine is null) return;
        int thr = int.TryParse(AlertThreshBox.Text, out int t) && t > 0 ? t : 1;
        var rule = new AlertRule
        {
            Name = string.IsNullOrWhiteSpace(AlertNameBox.Text) ? "Rule" : AlertNameBox.Text.Trim(),
            Query = string.IsNullOrWhiteSpace(AlertQueryBox.Text) ? "level>=error" : AlertQueryBox.Text.Trim(),
            ThresholdCount = thr,
            WindowSeconds = 60,
            CooldownSeconds = 30,
            WebhookUrl = string.IsNullOrWhiteSpace(AlertWebhookBox.Text) ? null : AlertWebhookBox.Text.Trim()
        };
        _alertEngine.UpsertRule(rule);
        RefreshAlertsAndControl();
        FooterStatus.Text = $"Added alert rule '{rule.Name}'";
    }

    private void OnDeleteAlertRuleClick(object sender, RoutedEventArgs e)
    {
        if (_alertEngine is null || AlertRulesGrid.SelectedItem is not AlertRule rule) return;
        _alertEngine.DeleteRule(rule.Id);
        RefreshAlertsAndControl();
        FooterStatus.Text = $"Deleted alert rule '{rule.Name}'";
    }

    private void OnApplyRemoteLevelClick(object sender, RoutedEventArgs e)
    {
        if (_levelControlStore is null) return;
        var current = _levelControlStore.GetSnapshot();
        var specs = new Dictionary<string, string>(current.ApplicationSpecs, StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(RemoteAppNameBox.Text) && !string.IsNullOrWhiteSpace(RemoteAppSpecBox.Text))
            specs[RemoteAppNameBox.Text.Trim()] = RemoteAppSpecBox.Text.Trim();
        _levelControlStore.Update(RemoteDefaultSpecBox.Text, specs);
        RefreshAlertsAndControl();
        FooterStatus.Text = "Updated remote LOGFORGE_FILTER level control";
    }

    private void OnRefreshAlertsControlClick(object sender, RoutedEventArgs e) => RefreshAlertsAndControl();

    public sealed record BubbleUpRowItem(
        string Field,
        string Value,
        double SelectionPct,
        double BaselinePct,
        double DeltaPct,
        double DivergenceScore);

    public sealed class LogRowItem
    {
        public LogRowItem(LogEvent evt, string? timeText = null, Brush? rowHighlightBrush = null)
        {
            Event = evt;
            TimeText = timeText ?? evt.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
            RowHighlightBrush = rowHighlightBrush ?? Brushes.Transparent;
        }
        public LogEvent Event { get; }
        public long SequenceId => Event.SequenceId;
        public string TimeText { get; }
        public Brush RowHighlightBrush { get; }
        public string LevelTag => Event.Level.ToShortTag();
        public string MachineRun => string.IsNullOrWhiteSpace(Event.RunId) ? Event.Machine : $"{Event.Machine} / {Event.RunId}";
        public string Stage => Event.Stage ?? string.Empty;
        public string ElapsedText => Event.ElapsedMs.HasValue ? Event.ElapsedMs.Value.ToString("F1", CultureInfo.InvariantCulture) : string.Empty;
        public string Logger => Event.Logger;
        public string Message => Event.Message;
        public string ArtifactBadge => Event.Artifacts.Count == 0
            ? string.Empty
            : string.Join(" ", Event.Artifacts.Select(a => a.Kind == LogArtifact.KindScreenshot ? "[IMG]" : (a.Kind == LogArtifact.KindPlaywrightTrace ? "[TRC]" : $"[{a.Kind}]")));

        public Brush LevelBrush => Event.Level switch
        {
            LogSeverity.Trace => Brushes.SlateGray,
            LogSeverity.Debug => Brushes.CornflowerBlue,
            LogSeverity.Info => Brushes.MediumSeaGreen,
            LogSeverity.Warn => Brushes.Goldenrod,
            LogSeverity.Error => Brushes.IndianRed,
            LogSeverity.Fatal => Brushes.Orchid,
            _ => Brushes.Gainsboro
        };
    }
}
