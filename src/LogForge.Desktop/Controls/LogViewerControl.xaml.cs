using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Rectangle = System.Windows.Shapes.Rectangle;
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
    private long _lastLoadedSeq;
    private long _pausedAtSeq;
    private bool _isPaused;
    private bool _isFollowing = true;
    private string? _selectedMachine;
    private string? _selectedRunId;
    private LogArtifact? _currentScreenshot;
    private LogArtifact? _currentTrace;

    public LogViewerControl()
    {
        InitializeComponent();
        EventsGrid.ItemsSource = _rows;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
        _timer.Tick += OnPollTick;
    }

    public void Attach(LogEventStore store, SavedFilterStore filterStore, string? endpointsSummary = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _filterStore = filterStore ?? throw new ArgumentNullException(nameof(filterStore));
        FooterEndpoints.Text = endpointsSummary ?? string.Empty;

        ReloadSavedFilters();
        _allEvents.Clear();
        _allEvents.AddRange(_store.GetSnapshot());
        _lastLoadedSeq = _allEvents.Count > 0 ? _allEvents[^1].SequenceId : _store.LatestSequenceId;

        RefreshMachineTree();
        RebuildVisibleRows();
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
                _rows.Add(new LogRowItem(evt));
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
        foreach (var evt in ordered)
            _rows.Add(new LogRowItem(evt));

        UpdateCounts();
        if (_isFollowing && !_isPaused && _rows.Count > 0)
            EventsGrid.ScrollIntoView(_rows[^1]);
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

    public sealed class LogRowItem
    {
        public LogRowItem(LogEvent evt) => Event = evt;
        public LogEvent Event { get; }
        public long SequenceId => Event.SequenceId;
        public string TimeText => Event.TimestampUtc.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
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
