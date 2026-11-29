namespace LogForge.Core.Models;

/// <summary>
/// Rich attachment linked to a structured log event (screenshot, Playwright trace, file, or URL).
/// </summary>
public sealed record LogArtifact(
    string Kind,
    string Path,
    string? Label = null,
    string? MimeType = null)
{
    public const string KindScreenshot = "screenshot";
    public const string KindPlaywrightTrace = "playwright_trace";
    public const string KindFile = "file";
    public const string KindUrl = "url";

    public static string InferMimeType(string kind, string path)
    {
        var ext = System.IO.Path.GetExtension(path).ToLowerInvariant();
        return ext switch
        {
            ".png" => "image/png",
            ".jpg" or ".jpeg" => "image/jpeg",
            ".webp" => "image/webp",
            ".gif" => "image/gif",
            ".bmp" => "image/bmp",
            ".svg" => "image/svg+xml",
            ".zip" => "application/zip",
            ".json" or ".ndjson" => "application/json",
            ".txt" or ".log" => "text/plain",
            ".html" or ".htm" => "text/html",
            _ => kind == KindScreenshot ? "image/png"
                : kind == KindPlaywrightTrace ? "application/zip"
                : "application/octet-stream"
        };
    }
}
