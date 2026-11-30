using System.Windows;
using LogForge.Desktop.Windows;
using LogForge.Host;

namespace LogForge.Desktop;

public partial class App : Application
{
    private LogForgeEmbedded? _embedded;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        int tcpPort = ParseIntArg(e.Args, "--tcp-port", 4560);
        int udpPort = ParseIntArg(e.Args, "--udp-port", 4561);
        int webPort = ParseIntArg(e.Args, "--web-port", 5177);
        bool demo = e.Args.Any(a => a.Equals("--demo", StringComparison.OrdinalIgnoreCase));
        var files = GetMultiArgs(e.Args, "--file");

        _embedded = await LogForgeEmbedded.StartAsync(o =>
        {
            o.TcpPort = tcpPort > 0 ? tcpPort : null;
            o.UdpPort = udpPort > 0 ? udpPort : null;
            o.WebPort = webPort > 0 ? webPort : null;
            o.EmitDemoData = demo;
            o.TailFiles.AddRange(files);
        });

        var endpoints = $"TCP:{_embedded.TcpPort?.ToString() ?? "-"}  UDP:{_embedded.UdpPort?.ToString() ?? "-"}  Web:{_embedded.WebUrl ?? "-"}";
        var window = new LogViewerWindow(
            _embedded.Store,
            _embedded.FilterStore,
            "LogForge Desktop",
            endpoints,
            _embedded.Alerts,
            _embedded.Annotations,
            _embedded.LevelControl);
        MainWindow = window;
        window.Show();
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        if (_embedded is not null)
        {
            await _embedded.DisposeAsync();
        }
        base.OnExit(e);
    }

    private static int ParseIntArg(string[] args, string name, int defaultVal)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase) && int.TryParse(args[i + 1], out int val))
                return val;
        }
        return defaultVal;
    }

    private static List<string> GetMultiArgs(string[] args, string name)
    {
        var list = new List<string>();
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(name, StringComparison.OrdinalIgnoreCase))
                list.Add(args[i + 1]);
        }
        return list;
    }
}
