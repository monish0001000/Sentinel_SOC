using System.Diagnostics;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Firebase;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Security;

namespace Sentinel.Agent.Core.Nex;

public sealed class AdminBroadcastPayload
{
    public string BroadcastId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string MediaType { get; set; } = "text"; // text | image | audio | video
    public string Title { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string MediaBase64 { get; set; } = string.Empty;
    public string MediaMimeType { get; set; } = string.Empty;
    public string MediaUrl { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string Status { get; set; } = "dismissed"; // active | dismissed
}

public sealed class LocalBroadcastState
{
    public string BroadcastId { get; set; } = string.Empty;
    public string MediaType { get; set; } = "text";
    public string Title { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string LocalMediaPath { get; set; } = string.Empty;
}

public sealed class WindowsBroadcastManager : IDisposable
{
    private readonly ILogger<WindowsBroadcastManager>? _logger;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(45) };
    private readonly string _broadcastDir;
    private readonly string _statePath;
    private readonly string _stopFlagPath;
    private string _activeBroadcastId = string.Empty;
    private int _workerPid;

    public WindowsBroadcastManager(ILogger<WindowsBroadcastManager>? logger = null)
    {
        _logger = logger;
        _broadcastDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SentinelSOC", "broadcast");
        Directory.CreateDirectory(_broadcastDir);
        _statePath = Path.Combine(_broadcastDir, "broadcast_state.json");
        _stopFlagPath = Path.Combine(_broadcastDir, "stop_broadcast.flag");
    }

    public async Task PollAndApplyAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        CancellationToken ct)
    {
        var remote = await firebase.FetchAdminBroadcastAsync(identity, idToken, ct);
        if (remote == null || !string.Equals(remote.Status, "active", StringComparison.OrdinalIgnoreCase))
        {
            DismissActive();
            return;
        }

        if (string.Equals(remote.BroadcastId, _activeBroadcastId, StringComparison.Ordinal))
        {
            return; // Already active
        }

        // Stop any previous broadcast before launching new one
        DismissActive();

        try
        {
            try { if (File.Exists(_stopFlagPath)) File.Delete(_stopFlagPath); } catch { /* ignore */ }

            string localMediaPath = string.Empty;
            if (!string.Equals(remote.MediaType, "text", StringComparison.OrdinalIgnoreCase))
            {
                localMediaPath = await MaterializeMediaFileAsync(remote, ct);
            }

            var localState = new LocalBroadcastState
            {
                BroadcastId = remote.BroadcastId,
                MediaType = remote.MediaType,
                Title = string.IsNullOrWhiteSpace(remote.Title) ? "SENTINEL SYSTEM ALERT" : remote.Title,
                Message = remote.Message,
                LocalMediaPath = localMediaPath
            };
            File.WriteAllText(_statePath, JsonSerializer.Serialize(localState));

            var exe = ResolveWorkspaceExePath();
            if (exe != null)
            {
                var (ok, pid, msg) = LockWorkstationHelper.StartInteractiveProcess(
                    exe,
                    $"--broadcast \"{_statePath}\"",
                    _broadcastDir);
                if (ok)
                {
                    _workerPid = pid;
                    _activeBroadcastId = remote.BroadcastId;
                    await firebase.AckAdminBroadcastAsync(identity, idToken, remote.BroadcastId, ct);
                }
                else
                {
                    _logger?.LogWarning("Failed launching interactive broadcast UI: {Message}", msg);
                }
            }
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed applying admin broadcast {BroadcastId}", remote.BroadcastId);
        }
    }

    public void DismissActive()
    {
        if (string.IsNullOrEmpty(_activeBroadcastId) && _workerPid == 0) return;

        try { File.WriteAllText(_stopFlagPath, DateTimeOffset.UtcNow.ToString("O")); } catch { /* ignore */ }

        if (_workerPid > 0)
        {
            try
            {
                using var proc = Process.GetProcessById(_workerPid);
                if (!proc.HasExited)
                {
                    proc.WaitForExit(800);
                    if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                }
            }
            catch { /* already exited */ }
            _workerPid = 0;
        }
        _activeBroadcastId = string.Empty;
    }

    private async Task<string> MaterializeMediaFileAsync(AdminBroadcastPayload remote, CancellationToken ct)
    {
        var ext = ResolveExtension(remote.MediaType, remote.MediaMimeType, remote.FileName);
        var path = Path.Combine(_broadcastDir, $"media_{remote.BroadcastId}{ext}");

        if (!string.IsNullOrWhiteSpace(remote.MediaBase64))
        {
            var bytes = Convert.FromBase64String(remote.MediaBase64);
            await File.WriteAllBytesAsync(path, bytes, ct);
            return path;
        }

        if (!string.IsNullOrWhiteSpace(remote.MediaUrl))
        {
            using var resp = await _http.GetAsync(remote.MediaUrl, ct);
            resp.EnsureSuccessStatusCode();
            var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
            await File.WriteAllBytesAsync(path, bytes, ct);
            return path;
        }

        return string.Empty;
    }

    private static string ResolveExtension(string mediaType, string mime, string fileName)
    {
        var fnExt = Path.GetExtension(fileName ?? string.Empty);
        if (!string.IsNullOrWhiteSpace(fnExt) && fnExt.Length <= 6) return fnExt;
        if (mime.Contains("png", StringComparison.OrdinalIgnoreCase)) return ".png";
        if (mime.Contains("jpeg", StringComparison.OrdinalIgnoreCase) || mime.Contains("jpg", StringComparison.OrdinalIgnoreCase)) return ".jpg";
        if (mime.Contains("webp", StringComparison.OrdinalIgnoreCase)) return ".webp";
        if (mime.Contains("wav", StringComparison.OrdinalIgnoreCase)) return ".wav";
        if (mime.Contains("mp3", StringComparison.OrdinalIgnoreCase) || mime.Contains("mpeg", StringComparison.OrdinalIgnoreCase)) return ".mp3";
        if (mime.Contains("mp4", StringComparison.OrdinalIgnoreCase)) return ".mp4";
        return mediaType switch
        {
            "image" => ".jpg",
            "audio" => ".mp3",
            "video" => ".mp4",
            _ => ".bin"
        };
    }

    private static string? ResolveWorkspaceExePath()
    {
        var candidates = new[]
        {
            Path.Combine(Path.GetDirectoryName(Environment.ProcessPath ?? string.Empty) ?? string.Empty, "Sentinel.Nex.Workspace.exe"),
            Path.Combine(AppContext.BaseDirectory, "Sentinel.Nex.Workspace.exe"),
            @"C:\Program Files\SentinelSOC\Agent\Sentinel.Nex.Workspace.exe",
            @"C:\Program Files\Sentinel SOC\Sentinel.Nex.Workspace.exe"
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    public void Dispose()
    {
        DismissActive();
        _http.Dispose();
    }
}
