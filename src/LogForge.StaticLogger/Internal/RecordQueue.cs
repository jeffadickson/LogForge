using System.Runtime.InteropServices;
using System.Text.Json;

namespace LogForge.StaticLogger.Internal;

/// <summary>
/// The records on their way to the writer thread. It is full at the first of two limits, records and bytes,
/// and then drops the oldest record or makes the call wait.
/// </summary>
internal sealed class RecordQueue(int capacity, long maxBytes, LogWhenFull whenFull)
{
    /// <summary>How many items the writer takes at once, and how many wake it before <see cref="CollectMs"/> is over.</summary>
    public const int BatchSize = 256;
    private const int CollectMs = 10;

    private readonly object _gate = new();
    private readonly LinkedList<DispatcherItem> _items = new();
    // Half of the smallest queue at most, so that waiting for company never makes a queue drop records.
    private readonly int _wakeCount = Math.Min(BatchSize, capacity / 2);
    private int _records;
    private long _bytes;
    private long _dropped;
    private int _waitingForRoom;
    private bool _urgent;
    private bool _closed;

    public long DroppedCount => Interlocked.Read(ref _dropped);

    public int Count
    {
        get { lock (_gate) return _items.Count; }
    }

    public void CountDropped() => Interlocked.Increment(ref _dropped);

    /// <summary>False if the queue is closed.</summary>
    public bool Add(PendingRecord record, bool mayWait)
    {
        var item = new DispatcherItem(record, Bytes: SizeOf(record));
        lock (_gate)
        {
            if (whenFull == LogWhenFull.Wait)
            {
                while (mayWait && !_closed && IsFull(item.Bytes))
                {
                    _urgent = true;
                    _waitingForRoom++;
                    Monitor.PulseAll(_gate);
                    Monitor.Wait(_gate);
                    _waitingForRoom--;
                }
            }
            else
            {
                while (_records > 0 && IsFull(item.Bytes)) DropOldest();
            }
            if (_closed) return false;
            _records++;
            _bytes += item.Bytes;
            Append(item, record.Level >= StaticLogLevel.Error);
            return true;
        }
    }

    /// <summary>False if the queue is closed.</summary>
    public bool AddFlush(ManualResetEventSlim signal)
    {
        lock (_gate)
        {
            if (_closed) return false;
            Append(new DispatcherItem(null, signal), urgent: true);
            return true;
        }
    }

    public void Close()
    {
        lock (_gate)
        {
            _closed = true;
            Monitor.PulseAll(_gate);
        }
    }

    /// <summary>Moves what is there to the batch, without waiting.</summary>
    public bool TryTake(List<DispatcherItem> batch)
    {
        lock (_gate)
        {
            while (batch.Count < BatchSize && _items.First is { } first)
            {
                _items.RemoveFirst();
                if (first.Value.Record is not null)
                {
                    _records--;
                    _bytes -= first.Value.Bytes;
                }
                batch.Add(first.Value);
            }
            if (_items.Count == 0) _urgent = false;
            if (_waitingForRoom > 0) Monitor.PulseAll(_gate);
            return batch.Count > 0;
        }
    }

    /// <summary>Waits for an item. False if the queue is closed and empty.</summary>
    public bool WaitForItems()
    {
        lock (_gate)
        {
            while (_items.Count == 0 && !_closed) Monitor.Wait(_gate);
            // Collect what follows, so that a burst doesn't wake the writer for every record.
            long until = Environment.TickCount64 + CollectMs;
            while (!_urgent && !_closed && _records < _wakeCount && until - Environment.TickCount64 is > 0 and var left)
                Monitor.Wait(_gate, (int)left);
            return _items.Count > 0;
        }
    }

    // One record always has room, however large it is.
    private bool IsFull(long moreBytes) => _records >= capacity || (_records > 0 && _bytes + moreBytes > maxBytes);

    private void DropOldest()
    {
        // A flush that waits in between stays where it is.
        var oldest = _items.First!;
        while (oldest.Value.Record is null) oldest = oldest.Next!;
        _items.Remove(oldest);
        _records--;
        _bytes -= oldest.Value.Bytes;
        CountDropped();
    }

    private void Append(DispatcherItem item, bool urgent)
    {
        _urgent |= urgent;
        _items.AddLast(item);
        if (urgent || _items.Count == 1 || _records == _wakeCount) Monitor.PulseAll(_gate);
    }

    /// <summary>About the memory that a record holds until it is written. What records share isn't counted.</summary>
    private static long SizeOf(PendingRecord record)
    {
        const int Rest = 300, PerField = 60;
        long size = Rest + 2L * (record.Message.Length + (record.Exception?.Length ?? 0));
        foreach (var field in record.Fields) size += PerField + SizeOf(field.TextOrObject);
        if (record.Done is { } done)
        {
            size += 2L * (done.Exception?.Length ?? 0);
            foreach (var kv in done.Properties) size += PerField + SizeOf(kv.Value);
        }
        return size;
    }

    private static long SizeOf(object? value) => value switch
    {
        string s => 2L * s.Length,
        string[] all => all.Sum(s => 32 + 2L * (s?.Length ?? 0)),
        Array { Rank: 1 } a when a.GetType().GetElementType()!.IsPrimitive => Buffer.ByteLength(a),
        JsonElement { ValueKind: not JsonValueKind.Undefined } e => JsonMarshal.GetRawUtf8Value(e).Length,
        _ => 0
    };
}
