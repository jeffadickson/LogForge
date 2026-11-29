using System.Runtime.CompilerServices;
using System.Threading.Channels;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Query;

namespace LogForge.Core.Storage;

/// <summary>
/// Thread-safe bounded ring buffer with monotonic SequenceId assignment,
/// pause-safe snapshot queries, and live Channel subscriptions.
/// </summary>
public sealed class LogEventStore
{
    private readonly Lock _gate = new();
    private readonly LogEvent[] _buffer;
    private readonly List<Channel<LogEvent>> _subscribers = new();
    private int _startIndex;
    private int _count;
    private long _nextSequenceId = 1;
    private long _totalIngested;

    public LogEventStore(int capacity = 100_000)
    {
        if (capacity <= 0)
            throw new ArgumentOutOfRangeException(nameof(capacity), "Capacity must be positive.");

        Capacity = capacity;
        _buffer = new LogEvent[capacity];
    }

    public int Capacity { get; }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _count;
            }
        }
    }

    public long LatestSequenceId
    {
        get
        {
            lock (_gate)
            {
                return _nextSequenceId - 1;
            }
        }
    }

    public long TotalIngested
    {
        get
        {
            lock (_gate)
            {
                return _totalIngested;
            }
        }
    }

    public LogEvent Append(LogEvent evt)
    {
        ArgumentNullException.ThrowIfNull(evt);
        LogEvent assigned;
        List<Channel<LogEvent>>? snapshotSubscribers = null;

        lock (_gate)
        {
            assigned = evt with
            {
                SequenceId = _nextSequenceId++,
                TimestampUtc = evt.TimestampUtc == default ? DateTimeOffset.UtcNow : evt.TimestampUtc.ToUniversalTime(),
                Machine = string.IsNullOrWhiteSpace(evt.Machine) ? Environment.MachineName : evt.Machine,
                Logger = string.IsNullOrWhiteSpace(evt.Logger) ? "App" : evt.Logger
            };

            AppendLocked(assigned);
            if (_subscribers.Count > 0)
                snapshotSubscribers = new List<Channel<LogEvent>>(_subscribers);
        }

        if (snapshotSubscribers is not null)
        {
            foreach (var channel in snapshotSubscribers)
            {
                channel.Writer.TryWrite(assigned);
            }
        }

        return assigned;
    }

    public IReadOnlyList<LogEvent> AppendRange(IEnumerable<LogEvent> events)
    {
        ArgumentNullException.ThrowIfNull(events);
        var added = new List<LogEvent>();
        List<Channel<LogEvent>>? snapshotSubscribers = null;

        lock (_gate)
        {
            foreach (var evt in events)
            {
                if (evt is null) continue;
                var assigned = evt with
                {
                    SequenceId = _nextSequenceId++,
                    TimestampUtc = evt.TimestampUtc == default ? DateTimeOffset.UtcNow : evt.TimestampUtc.ToUniversalTime(),
                    Machine = string.IsNullOrWhiteSpace(evt.Machine) ? Environment.MachineName : evt.Machine,
                    Logger = string.IsNullOrWhiteSpace(evt.Logger) ? "App" : evt.Logger
                };
                AppendLocked(assigned);
                added.Add(assigned);
            }

            if (added.Count > 0 && _subscribers.Count > 0)
                snapshotSubscribers = new List<Channel<LogEvent>>(_subscribers);
        }

        if (snapshotSubscribers is not null)
        {
            foreach (var channel in snapshotSubscribers)
            {
                foreach (var item in added)
                {
                    channel.Writer.TryWrite(item);
                }
            }
        }

        return added;
    }

    private void AppendLocked(LogEvent assigned)
    {
        if (_count < Capacity)
        {
            int writeIndex = (_startIndex + _count) % Capacity;
            _buffer[writeIndex] = assigned;
            _count++;
        }
        else
        {
            _buffer[_startIndex] = assigned;
            _startIndex = (_startIndex + 1) % Capacity;
        }
        _totalIngested++;
    }

    public IReadOnlyList<LogEvent> GetSnapshot()
    {
        lock (_gate)
        {
            var result = new LogEvent[_count];
            for (int i = 0; i < _count; i++)
            {
                result[i] = _buffer[(_startIndex + i) % Capacity];
            }
            return result;
        }
    }

    public IReadOnlyList<LogEvent> GetEventsAfter(long afterSequenceId, int? limit = null)
    {
        lock (_gate)
        {
            var list = new List<LogEvent>();
            for (int i = 0; i < _count; i++)
            {
                var evt = _buffer[(_startIndex + i) % Capacity];
                if (evt.SequenceId > afterSequenceId)
                {
                    list.Add(evt);
                    if (limit.HasValue && list.Count >= limit.Value)
                        break;
                }
            }
            return list;
        }
    }

    public int CountAfter(long afterSequenceId)
    {
        lock (_gate)
        {
            if (_count == 0) return 0;
            int count = 0;
            for (int i = _count - 1; i >= 0; i--)
            {
                var evt = _buffer[(_startIndex + i) % Capacity];
                if (evt.SequenceId <= afterSequenceId)
                    break;
                count++;
            }
            return count;
        }
    }

    public bool TryGetBySequenceId(long sequenceId, out LogEvent? evt)
    {
        lock (_gate)
        {
            int lo = 0;
            int hi = _count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) / 2);
                var item = _buffer[(_startIndex + mid) % Capacity];
                if (item.SequenceId == sequenceId)
                {
                    evt = item;
                    return true;
                }
                if (item.SequenceId < sequenceId)
                    lo = mid + 1;
                else
                    hi = mid - 1;
            }
            evt = null;
            return false;
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            Array.Clear(_buffer, 0, _buffer.Length);
            _startIndex = 0;
            _count = 0;
        }
    }

    public async IAsyncEnumerable<LogEvent> Subscribe(
        int subscriberCapacity = 4096,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        var channel = Channel.CreateBounded<LogEvent>(new BoundedChannelOptions(subscriberCapacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

        lock (_gate)
        {
            _subscribers.Add(channel);
        }

        try
        {
            await foreach (var item in channel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                yield return item;
            }
        }
        finally
        {
            lock (_gate)
            {
                _subscribers.Remove(channel);
            }
            channel.Writer.TryComplete();
        }
    }

    public async Task ExportNdjsonAsync(Stream destination, LogFilter? filter = null, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var snapshot = GetSnapshot();
        await using var writer = new StreamWriter(destination, leaveOpen: true);
        foreach (var evt in snapshot)
        {
            ct.ThrowIfCancellationRequested();
            if (filter is not null && !LogQueryEvaluator.Matches(evt, filter))
                continue;
            await writer.WriteLineAsync(LogEventSerializer.SerializeNdjsonLine(evt)).ConfigureAwait(false);
        }
        await writer.FlushAsync(ct).ConfigureAwait(false);
    }

    public async Task<int> ImportNdjsonAsync(Stream source, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        using var reader = new StreamReader(source, leaveOpen: true);
        int imported = 0;
        string? line;
        while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
        {
            if (LogEventSerializer.TryParsePayload(line, out var events))
            {
                var added = AppendRange(events);
                imported += added.Count;
            }
        }
        return imported;
    }
}
