using System.Diagnostics;
using LogForge.Core.Models;

namespace LogForge.Core.Artifacts;

public sealed record ArtifactOpenResult(bool Success, string CommandUsed, string Message);

/// <summary>
/// Opens screenshots, Playwright traces (.zip), files, and URLs directly from a log event.
/// </summary>
public static class ArtifactOpener
{
    public static ArtifactOpenResult Open(LogArtifact artifact)
    {
        ArgumentNullException.ThrowIfNull(artifact);

        if (string.IsNullOrWhiteSpace(artifact.Path))
            return new ArtifactOpenResult(false, "", "Artifact path is empty.");

        if (artifact.Kind == LogArtifact.KindUrl || Uri.TryCreate(artifact.Path, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
        {
            return LaunchShell(artifact.Path);
        }

        var fullPath = Path.GetFullPath(artifact.Path);
        if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
        {
            return new ArtifactOpenResult(false, "", $"Artifact file not found: {fullPath}");
        }

        if (artifact.Kind == LogArtifact.KindPlaywrightTrace)
        {
            var pw = FindExecutable("playwright") ?? FindExecutable("npx");
            if (pw is not null)
            {
                var isNpx = Path.GetFileNameWithoutExtension(pw).Equals("npx", StringComparison.OrdinalIgnoreCase);
                var args = isNpx
                    ? $"playwright show-trace \"{fullPath}\""
                    : $"show-trace \"{fullPath}\"";
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = pw,
                        Arguments = args,
                        UseShellExecute = false,
                        CreateNoWindow = true
                    };
                    Process.Start(psi);
                    return new ArtifactOpenResult(true, $"{pw} {args}", $"Launched Playwright Trace Viewer for {Path.GetFileName(fullPath)}");
                }
                catch (Exception ex)
                {
                    // Fall through to shell open if playwright CLI failed to launch
                    var fallback = LaunchShell(fullPath);
                    return fallback with { Message = $"Playwright CLI launch failed ({ex.Message}); {fallback.Message}" };
                }
            }
        }

        return LaunchShell(fullPath);
    }

    private static ArtifactOpenResult LaunchShell(string target)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = target,
                UseShellExecute = true
            };
            Process.Start(psi);
            return new ArtifactOpenResult(true, target, $"Opened {Path.GetFileName(target)} with default OS handler.");
        }
        catch (Exception ex)
        {
            return new ArtifactOpenResult(false, target, $"Failed to open {target}: {ex.Message}");
        }
    }

    private static string? FindExecutable(string name)
    {
        var pathEnv = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrWhiteSpace(pathEnv)) return null;

        string[] extensions = OperatingSystem.IsWindows()
            ? [".exe", ".cmd", ".bat", ""]
            : [""];

        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (var ext in extensions)
            {
                var candidate = Path.Combine(dir.Trim(), name + ext);
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        return null;
    }
}
