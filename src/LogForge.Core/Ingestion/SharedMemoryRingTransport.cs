using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.Text;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Lock-free binary-framed Shared-Memory Ring Buffer transport (OS MemoryMappedFile, 0 external deps).
/// Layout:
///   [0..4]   Magic ("LFRM")
///   [4..8]   Version (1)
///   [8..16]  RingCapacity (bytes)
///   [16..24] WriteCursor (monotonic byte offset)
///   [24..32] ReadCursor  (monotonic byte offset)
///   [64..]   Circular data region of [u32 len][utf8 frame] records
/// Supports sub-microsecond local IPC without kernel TCP/UDP/pipe copies.
/// </summary>
public sealed class SharedMemoryRingTransport : IDisposable
{
    public const int HeaderBytes = 64;
    private const uint MagicValue = 0x4D52464C; // "LFRM"

    private readonly MemoryMappedFile _mmf;
    private readonly MemoryMappedViewAccessor _view;
    private readonly long _ringCapacity;
    private readonly string _backingPath;
    private readonly bool _ownsBackingFile;

    private SharedMemoryRingTransport(MemoryMappedFile mmf, MemoryMappedViewAccessor view, long ringCapacity, string backingPath, bool ownsBackingFile)
    {
        _mmf = mmf;
        _view = view;
        _ringCapacity = ringCapacity;
        _backingPath = backingPath;
        _ownsBackingFile = ownsBackingFile;
    }

    public string BackingPath => _backingPath;
    public long RingCapacity => _ringCapacity;

    public static SharedMemoryRingTransport CreateOrOpen(string backingFilePath, long ringCapacityBytes = 2 * 1024 * 1024, bool ownsBackingFile = false)
    {
        long cap = Math.Max(4096, ringCapacityBytes);
        long total = HeaderBytes + cap;
        var dir = Path.GetDirectoryName(backingFilePath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);

        var fs = new FileStream(backingFilePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
        if (fs.Length < total) fs.SetLength(total);

        var mmf = MemoryMappedFile.CreateFromFile(fs, null, total, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: false);
        var view = mmf.CreateViewAccessor(0, total, MemoryMappedFileAccess.ReadWrite);

        if (view.ReadUInt32(0) != MagicValue)
        {
            view.Write(0, MagicValue);
            view.Write(4, 1u);
            view.Write(8, cap);
            view.Write(16, 0L);
            view.Write(24, 0L);
        }
        else
        {
            long headerCap = view.ReadInt64(8);
            long maxCap = 256L * 1024L * 1024L;
            if (headerCap < 4096 || headerCap > maxCap || HeaderBytes + headerCap > total)
            {
                view.Dispose();
                mmf.Dispose();
                throw new InvalidDataException($"Invalid shared memory ring capacity in header: {headerCap}.");
            }
            cap = headerCap;
        }

        return new SharedMemoryRingTransport(mmf, view, cap, backingFilePath, ownsBackingFile);
    }

    public bool TryWriteFrame(ReadOnlySpan<byte> payload)
    {
        int frameLen = 4 + payload.Length;
        if (frameLen >= _ringCapacity) return false;

        long writePos = _view.ReadInt64(16);
        long readPos = _view.ReadInt64(24);
        if (readPos < 0 || writePos < readPos) return false;
        long used = writePos - readPos;
        if (used + frameLen > _ringCapacity)
            return false;

        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(lenBuf, (uint)payload.Length);
        WriteCircular(writePos, lenBuf);
        WriteCircular(writePos + 4, payload);
        Thread.MemoryBarrier();
        _view.Write(16, writePos + frameLen);
        return true;
    }

    public bool TryWriteUtf8(string text) => TryWriteFrame(Encoding.UTF8.GetBytes(text));

    public int DrainIntoStore(LogEventStore store, int maxFrames = 4096)
    {
        int count = 0;
        long readPos = _view.ReadInt64(24);
        long writePos = _view.ReadInt64(16);
        Thread.MemoryBarrier();

        byte[] lenBuf = new byte[4];
        while (count < maxFrames && readPos + 4 <= writePos)
        {
            ReadCircular(readPos, lenBuf);
            uint len = BinaryPrimitives.ReadUInt32LittleEndian(lenBuf);
            if (len == 0 || len > _ringCapacity || readPos + 4 + len > writePos)
                break;

            byte[] payload = new byte[len];
            ReadCircular(readPos + 4, payload);
            readPos += 4 + len;

            var line = Encoding.UTF8.GetString(payload);
            if (LogEventSerializer.TryParsePayload(line, out var events))
                store.AppendRange(events);
            count++;
        }

        if (count > 0)
        {
            Thread.MemoryBarrier();
            _view.Write(24, readPos);
        }
        return count;
    }

    private void WriteCircular(long logicalPos, ReadOnlySpan<byte> src)
    {
        long offset = logicalPos % _ringCapacity;
        int first = (int)Math.Min(src.Length, _ringCapacity - offset);
        for (int i = 0; i < first; i++)
            _view.Write(HeaderBytes + offset + i, src[i]);
        int rem = src.Length - first;
        for (int i = 0; i < rem; i++)
            _view.Write(HeaderBytes + i, src[first + i]);
    }

    private void ReadCircular(long logicalPos, Span<byte> dst)
    {
        long offset = logicalPos % _ringCapacity;
        int first = (int)Math.Min(dst.Length, _ringCapacity - offset);
        for (int i = 0; i < first; i++)
            dst[i] = _view.ReadByte(HeaderBytes + offset + i);
        int rem = dst.Length - first;
        for (int i = 0; i < rem; i++)
            dst[first + i] = _view.ReadByte(HeaderBytes + i);
    }

    public void Dispose()
    {
        _view.Dispose();
        _mmf.Dispose();
        if (_ownsBackingFile && File.Exists(_backingPath))
        {
            try { File.Delete(_backingPath); } catch { }
        }
    }
}
