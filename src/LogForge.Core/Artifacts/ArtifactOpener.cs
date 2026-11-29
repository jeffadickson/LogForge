using System.Diagnostics;
using LogForge.Core.Models;

namespace LogForge.Core.Artifacts;

public sealed record ArtifactOpenResult(bool Success, string CommandUsed, string Message);

public enum ArtifactValidationStatus
{
    Ok,
    NotFound,
    InvalidPath,
    ExtensionBlocked,
    OutsideAllowedRoots,
    SymlinkError
}

/// <summary>
/// Security policy restricting which local files/extensions LogForge may serve or open.
/// </summary>
public sealed class ArtifactPolicy
{
    public static readonly string[] DefaultAllowedExtensions =
    [
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg",
        ".zip", ".json", ".ndjson", ".log", ".txt",
        ".har", ".trace", ".mp4", ".webm", ".html", ".xml", ".csv"
    ];

    public List<string> AllowedRoots { get; } = new();
    public bool RequireAllowedRoots { get; set; }
    public bool AllowUrls { get; set; } = true;
    public HashSet<string> AllowedExtensions { get; } = new(DefaultAllowedExtensions, StringComparer.OrdinalIgnoreCase);

    public bool TryValidateLocalFile(string? path, out string resolvedPath, out string error) =>
        ValidateLocalFile(path, out resolvedPath, out error) == ArtifactValidationStatus.Ok;

    public ArtifactValidationStatus ValidateLocalFile(string? path, out string resolvedPath, out string error)
    {
        resolvedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(path))
        {
            error = "Artifact path is empty.";
            return ArtifactValidationStatus.InvalidPath;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception ex)
        {
            error = $"Invalid artifact path: {ex.Message}";
            return ArtifactValidationStatus.InvalidPath;
        }

        if (!File.Exists(fullPath))
        {
            error = $"Artifact file not found: {fullPath}";
            return ArtifactValidationStatus.NotFound;
        }

        string finalPath = fullPath;
        try
        {
            var target = File.ResolveLinkTarget(fullPath, returnFinalTarget: true);
            if (target is not null)
            {
                finalPath = Path.GetFullPath(target.FullName);
                if (!File.Exists(finalPath))
                {
                    error = $"Resolved artifact symlink target not found: {finalPath}";
                    return ArtifactValidationStatus.SymlinkError;
                }
            }
        }
        catch (Exception ex)
        {
            error = $"Failed to resolve artifact link target: {ex.Message}";
            return ArtifactValidationStatus.SymlinkError;
        }

        if (AllowedExtensions.Count > 0)
        {
            var ext = Path.GetExtension(finalPath);
            if (string.IsNullOrEmpty(ext) || !AllowedExtensions.Contains(ext))
            {
                error = $"Artifact extension '{ext}' is blocked by ArtifactPolicy.";
                return ArtifactValidationStatus.ExtensionBlocked;
            }
        }

        if (RequireAllowedRoots || AllowedRoots.Count > 0)
        {
            if (AllowedRoots.Count == 0)
            {
                error = "Artifact access denied: strict policy enabled with no AllowedRoots.";
                return ArtifactValidationStatus.OutsideAllowedRoots;
            }

            var cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            bool inside = false;
            foreach (var rawRoot in AllowedRoots)
            {
                if (string.IsNullOrWhiteSpace(rawRoot)) continue;
                var canonRoot = Path.GetFullPath(rawRoot);
                try
                {
                    var dirTarget = Directory.ResolveLinkTarget(canonRoot, returnFinalTarget: true);
                    if (dirTarget is not null) canonRoot = Path.GetFullPath(dirTarget.FullName);
                }
                catch { }

                var rootTrimmed = Path.TrimEndingDirectorySeparator(canonRoot);
                var rootWithSep = rootTrimmed + Path.DirectorySeparatorChar;

                if (string.Equals(finalPath, rootTrimmed, cmp) ||
                    finalPath.StartsWith(rootWithSep, cmp))
                {
                    if (string.Equals(fullPath, finalPath, cmp) ||
                        string.Equals(fullPath, rootTrimmed, cmp) ||
                        fullPath.StartsWith(rootWithSep, cmp))
                    {
                        inside = true;
                        break;
                    }
                }
            }

            if (!inside)
            {
                error = $"Artifact path '{finalPath}' is outside configured AllowedRoots.";
                return ArtifactValidationStatus.OutsideAllowedRoots;
            }
        }

        resolvedPath = finalPath;
        error = string.Empty;
        return ArtifactValidationStatus.Ok;
    }
}

/// <summary>
/// Opens screenshots, Playwright traces (.zip), files, and URLs directly from a log event.
/// </summary>
public static class ArtifactOpener
{
    public static ArtifactOpenResult Open(LogArtifact artifact, ArtifactPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(artifact);

        if (string.IsNullOrWhiteSpace(artifact.Path))
            return new ArtifactOpenResult(false, "", "Artifact path is empty.");

        if (artifact.Kind == LogArtifact.KindUrl ||
            (Uri.TryCreate(artifact.Path, UriKind.Absolute, out var uri) &&
             (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)))
        {
            if (policy is not null && !policy.AllowUrls)
                return new ArtifactOpenResult(false, "", "Opening URL artifacts is blocked by ArtifactPolicy.");
            return LaunchShell(artifact.Path);
        }

        string fullPath;
        if (policy is not null)
        {
            if (!policy.TryValidateLocalFile(artifact.Path, out fullPath, out var err))
                return new ArtifactOpenResult(false, "", err);
        }
        else
        {
            fullPath = Path.GetFullPath(artifact.Path);
            if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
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
