using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using LogForge.Core.Models;
using LogForge.Core.Protocol;
using LogForge.Core.Storage;
using Microsoft.Win32.SafeHandles;

namespace LogForge.Core.Ingestion;

/// <summary>
/// Zero-dependency Serial / UART log ingestor for embedded devices (ESP32, STM32, Arduino, FTDI).
/// - Windows: Native Win32 kernel32 CreateFileW + SetCommState (8N1) + SetCommTimeouts (0 NuGet deps).
/// - Linux/macOS: Configures TTY baud rate via stty and streams from `/dev/ttyUSB*` or `/dev/cu.*`.
/// Automatically parses NDJSON, CLEF, logfmt, and Syslog lines, or wraps plain UART lines as structured events.
/// </summary>
public sealed class SerialLogReader : IAsyncDisposable
{
    private readonly LogEventStore _store;
    private readonly string _portName;
    private readonly int _baudRate;
    private Stream? _stream;
    private CancellationTokenSource? _cts;
    private Task? _readLoop;

    public SerialLogReader(LogEventStore store, string portName, int baudRate = 115200)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _portName = string.IsNullOrWhiteSpace(portName) ? throw new ArgumentException("Port name required", nameof(portName)) : portName.Trim();
        _baudRate = Math.Max(300, baudRate);
    }

    public string PortName => _portName;
    public int BaudRate => _baudRate;
    public bool IsRunning => _readLoop is not null;

    /// <summary>
    /// Parse a single serial port spec like "COM3@115200", "COM3:921600", or "/dev/ttyUSB0@115200".
    /// </summary>
    public static (string Port, int BaudRate) ParseSpec(string spec, int defaultBaud = 115200)
    {
        var s = spec.Trim();
        int idx = s.LastIndexOf('@');
        if (idx < 0 && !s.Contains(":\\"))
            idx = s.LastIndexOf(':');
        if (idx > 0 && int.TryParse(s[(idx + 1)..], out int baud) && baud >= 300)
            return (s[..idx].Trim(), baud);
        return (s, defaultBaud);
    }

    public void Start()
    {
        if (_readLoop is not null) return;
        _stream = OpenSerialStream(_portName, _baudRate);
        _cts = new CancellationTokenSource();
        _readLoop = Task.Run(() => ReadLoopAsync(_stream, _cts.Token));
    }

    /// <summary>
    /// Starts reading UART/serial lines from an arbitrary stream (useful for unit tests and virtual serial bridges).
    /// </summary>
    public static SerialLogReader StartFromStream(LogEventStore store, Stream stream, string portName = "UART0", int baudRate = 115200)
    {
        var reader = new SerialLogReader(store, portName, baudRate) { _stream = stream };
        reader._cts = new CancellationTokenSource();
        reader._readLoop = Task.Run(() => reader.ReadLoopAsync(stream, reader._cts.Token));
        return reader;
    }

    private async Task ReadLoopAsync(Stream stream, CancellationToken ct)
    {
        try
        {
            var lineReader = new TcpNdjsonListener.BoundedStreamLineReader(stream, 65_536);
            while (!ct.IsCancellationRequested)
            {
                var (eof, oversized, rawLine) = await lineReader.ReadLineAsync(ct).ConfigureAwait(false);
                if (oversized)
                {
                    _store.IncrementDroppedOversized();
                    if (eof) break;
                    continue;
                }
                if (!string.IsNullOrEmpty(rawLine))
                {
                    var cleaned = SanitizeSerialLine(rawLine);
                    if (!string.IsNullOrWhiteSpace(cleaned))
                        IngestSerialLine(cleaned);
                }
                if (eof) break;
            }
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private void IngestSerialLine(string line)
    {
        var trimmed = line.Trim();
        if (trimmed.StartsWith('{') || trimmed.StartsWith('<') || trimmed.Contains('='))
        {
            if (LogEventSerializer.TryParsePayload(trimmed, out var parsed) && parsed.Count > 0)
            {
                foreach (var e in parsed)
                {
                    var props = new Dictionary<string, object?>(e.Properties, StringComparer.OrdinalIgnoreCase);
                    props.TryAdd("SerialPort", _portName);
                    props.TryAdd("BaudRate", _baudRate);
                    var enriched = e with
                    {
                        Logger = string.IsNullOrWhiteSpace(e.Logger) || e.Logger == "Default" ? $"Serial.{_portName}" : e.Logger,
                        Properties = props
                    };
                    _store.Append(enriched);
                }
                return;
            }
        }

        // Plain-text firmware / microcontroller UART log line
        var level = InferPlainTextSeverity(trimmed);
        var evt = new LogEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Level = level,
            Logger = $"Serial.{_portName}",
            Machine = Environment.MachineName,
            Message = trimmed,
            Properties = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase)
            {
                ["SerialPort"] = _portName,
                ["BaudRate"] = _baudRate
            }
        };
        _store.Append(evt);
    }

    internal static string SanitizeSerialLine(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (c == '\0' || c == '\r') continue;
            if (c >= 0x20 || c == '\t') sb.Append(c);
        }
        return sb.ToString();
    }

    private static LogSeverity InferPlainTextSeverity(string line)
    {
        if (line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) || line.Contains("PANIC", StringComparison.OrdinalIgnoreCase))
            return LogSeverity.Fatal;
        if (line.Contains("ERROR", StringComparison.OrdinalIgnoreCase) || line.StartsWith("E (", StringComparison.Ordinal))
            return LogSeverity.Error;
        if (line.Contains("WARN", StringComparison.OrdinalIgnoreCase) || line.StartsWith("W (", StringComparison.Ordinal))
            return LogSeverity.Warn;
        if (line.Contains("DEBUG", StringComparison.OrdinalIgnoreCase) || line.StartsWith("D (", StringComparison.Ordinal))
            return LogSeverity.Debug;
        if (line.Contains("TRACE", StringComparison.OrdinalIgnoreCase) || line.StartsWith("V (", StringComparison.Ordinal))
            return LogSeverity.Trace;
        return LogSeverity.Info;
    }

    private static Stream OpenSerialStream(string portName, int baudRate)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            string winPath = portName.StartsWith(@"\\.\", StringComparison.Ordinal) ? portName : $@"\\.\{portName}";
            var handle = CreateFileW(winPath, GENERIC_READ, 0, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
            if (handle.IsInvalid)
                throw new IOException($"Failed to open serial port '{portName}' (Win32 error {Marshal.GetLastWin32Error()})");

            var dcb = new DCB { DCBlength = (uint)Marshal.SizeOf<DCB>() };
            if (GetCommState(handle, ref dcb))
            {
                dcb.BaudRate = (uint)baudRate;
                dcb.ByteSize = 8;
                dcb.Parity = 0;   // NOPARITY
                dcb.StopBits = 0; // ONESTOPBIT
                SetCommState(handle, ref dcb);
            }
            var timeouts = new COMMTIMEOUTS
            {
                ReadIntervalTimeout = 50,
                ReadTotalTimeoutMultiplier = 0,
                ReadTotalTimeoutConstant = 200
            };
            SetCommTimeouts(handle, ref timeouts);
            return new FileStream(handle, FileAccess.Read, 4096, isAsync: false);
        }
        else
        {
            try
            {
                var flag = RuntimeInformation.IsOSPlatform(OSPlatform.OSX) ? "-f" : "-F";
                using var p = Process.Start(new ProcessStartInfo("stty", $"{flag} {portName} {baudRate} cs8 -cstopb -parenb raw -echo")
                {
                    UseShellExecute = false,
                    RedirectStandardError = true
                });
                p?.WaitForExit(1000);
            }
            catch { }
            return new FileStream(portName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _cts.Dispose();
            _cts = null;
        }
        if (_stream is not null)
        {
            try { await _stream.DisposeAsync().ConfigureAwait(false); } catch { }
            _stream = null;
        }
        if (_readLoop is not null)
        {
            try { await _readLoop.ConfigureAwait(false); } catch { }
            _readLoop = null;
        }
    }

    // --- Zero-Dependency Win32 Serial / UART P/Invoke ---
    private const uint GENERIC_READ = 0x80000000;
    private const uint OPEN_EXISTING = 3;

    [StructLayout(LayoutKind.Sequential)]
    private struct DCB
    {
        public uint DCBlength;
        public uint BaudRate;
        public uint Flags;
        public ushort wReserved;
        public ushort XonLim;
        public ushort XoffLim;
        public byte ByteSize;
        public byte Parity;
        public byte StopBits;
        public sbyte XonChar;
        public sbyte XoffChar;
        public sbyte ErrorChar;
        public sbyte EofChar;
        public sbyte EvtChar;
        public ushort wReserved1;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct COMMTIMEOUTS
    {
        public uint ReadIntervalTimeout;
        public uint ReadTotalTimeoutMultiplier;
        public uint ReadTotalTimeoutConstant;
        public uint WriteTotalTimeoutMultiplier;
        public uint WriteTotalTimeoutConstant;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetCommState(SafeFileHandle hFile, ref DCB lpDCB);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetCommState(SafeFileHandle hFile, ref DCB lpDCB);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetCommTimeouts(SafeFileHandle hFile, ref COMMTIMEOUTS lpCommTimeouts);
}
