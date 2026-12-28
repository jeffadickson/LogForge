// Runs a script of tests/same_behavior/run.py with the C# version. The format is described there.
using System.Globalization;
using LogForge.StaticLogger;

var settings = new List<Action<LogConfig>> { c => { c.Application = "app"; c.Machine = "machine"; } };
var scopes = new Stack<Log.ScopeGuard>();

foreach (string line in File.ReadLines(args[0]))
{
    string[] words = line.Split('\t');
    switch (words[0])
    {
        case "config": settings.Add(Setting(words[1], words[2])); break;
        case "configure": Log.Configure(c => settings.ForEach(set => set(c))); break;
        case "log":
            for (int n = int.Parse(words[1]); n > 0; n--)
                Log.LogEvent(Enum.Parse<StaticLogLevel>(words[2]), words[4], logger: words[3].Length > 0 ? words[3] : "app", fields: FieldsOf(words[5..]));
            break;
        case "count":
            for (int i = 0; i < int.Parse(words[1]); i++) Log.LogEvent(StaticLogLevel.Info, words[2], logger: "app", fields: ("I", i));
            break;
        case "global": Log.SetGlobalProperty(words[1], ValueOf(words[2], words[3])); break;
        case "scope": scopes.Push(Log.Scope(FieldsOf(words[1..]))); break;
        case "end_scope": scopes.Pop().Dispose(); break;
        case "sink": Log.AddSink(_ => { }); break;
        case "slow_sink": Log.AddSink(_ => Thread.Sleep(300)); break;
        case "template": Log.InfoTemplate(words[1], FieldsOf(words[2..])); break;
        case "set_enabled": Log.SetEnabled(words[1] == "true"); break;
        case "disable": Log.Disable(words[1]); break;
        case "enable": Log.Enable(words[1]); break;
        case "flush": Log.Flush(TimeSpan.FromSeconds(20)); break;
        case "sleep": Thread.Sleep(1000); break;
        case "print_dropped": Console.WriteLine($"dropped {Log.DroppedCount}"); break;
        case "wait":
            Console.WriteLine("waiting");
            Console.ReadLine();
            break;
        default: throw new ArgumentException(line);
    }
}

static object? ValueOf(string type, string text) => type switch
{
    "text" => text,
    "int" => long.Parse(text, CultureInfo.InvariantCulture),
    "number" => double.Parse(text, CultureInfo.InvariantCulture),
    "bool" => text == "true",
    "null" => null,
    "quantity" when text.Split('|') is [var kind, var si, var unit] =>
        new StaticQuantity { Kind = kind, SiValue = double.Parse(si, CultureInfo.InvariantCulture), DisplayUnit = unit },
    "nested" => new Dictionary<string, object> { ["user"] = "ann", ["password"] = "hunter2", ["list"] = new object[] { 1, new Dictionary<string, string> { ["Token"] = "abc" } } },
    _ => throw new ArgumentException(type)
};

static LogField[] FieldsOf(string[] words) =>
    words.Chunk(3).Select(w => (LogField)(w[0], ValueOf(w[1], w[2]))).ToArray();

static Action<LogConfig> Setting(string key, string value) => key switch
{
    "file_path" => c => c.FilePath = value,
    "http_endpoint" => c => c.HttpEndpoint = value,
    "tcp_endpoint" => c => c.TcpEndpoint = value,
    "spool_dir" => c => c.SpoolDirectory = value,
    "run_id" => c => c.RunId = value,
    "filter" => c => c.FilterSpec = value,
    "minimum_level" => c => c.MinimumLevel = Enum.Parse<StaticLogLevel>(value),
    "queue_capacity" => c => c.QueueCapacity = int.Parse(value),
    "queue_max_bytes" => c => c.QueueMaxBytes = long.Parse(value),
    "when_full" => c => c.WhenFull = value == "wait" ? LogWhenFull.Wait : LogWhenFull.DropOldest,
    "redact_mode" => c => c.RedactMode = value == "mask" ? StaticRedactionMode.Mask : StaticRedactionMode.HmacHash,
    "sampling_initial" => c => c.SamplingInitial = int.Parse(value),
    "sampling_thereafter" => c => c.SamplingThereafter = int.Parse(value),
    "max_file_bytes" => c => c.MaxFileBytes = long.Parse(value),
    "file_retention" => c => c.FileRetentionCount = int.Parse(value),
    "compress" => c => { c.CompressRotatedFiles = true; c.FileCompression = value; },
    _ => throw new ArgumentException(key)
};
