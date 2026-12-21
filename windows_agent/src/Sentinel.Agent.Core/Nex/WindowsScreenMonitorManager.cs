using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Firebase;
using Sentinel.Agent.Core.Models;
using Sentinel.Agent.Core.Security;

namespace Sentinel.Agent.Core.Nex;

public sealed class WindowsScreenMonitorManager : IDisposable
{
    private sealed class PendingTelegramItem
    {
        public required ScreenCaptureRecord Record { get; init; }
        public required string FilePath { get; init; }
    }

    private sealed class LiveMeta
    {
        public string? sessionId { get; set; }
        public int seq { get; set; }
        public int width { get; set; }
        public int height { get; set; }
    }

    private readonly ILogger<WindowsScreenMonitorManager>? _logger;
    private readonly HttpClient _telegramHttp = new() { Timeout = TimeSpan.FromSeconds(25) };
    private readonly ConcurrentQueue<PendingTelegramItem> _telegramQueue = new();
    private readonly object _stateLock = new();

    private readonly string _jobDir;
    private readonly string _pendingDir;
    private readonly string _deliveringDir;

    private int _workerPid;
    private int _lastUploadedSeq;
    private int _telegramWorkerRunning;
    private volatile bool _oneShotPendingUpload;
    private string? _botToken;
    private string? _chatId;

    public ScreenMonitorState State { get; } = new();

    public WindowsScreenMonitorManager(ILogger<WindowsScreenMonitorManager>? logger = null, string? customJobDir = null)
    {
        _logger = logger;
        _jobDir = customJobDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SentinelSOC", "screen_monitor");
        _pendingDir = Path.Combine(_jobDir, "pending_screenshots");
        _deliveringDir = Path.Combine(_jobDir, "delivering_screenshots");
    }

    public void UpdateTelegramCredentials(string? botToken, string? chatId)
    {
        lock (_stateLock)
        {
            _botToken = string.IsNullOrWhiteSpace(botToken) ? null : botToken.Trim();
            _chatId = string.IsNullOrWhiteSpace(chatId) ? null : chatId.Trim();
            if (!State.Active)
            {
                State.TelegramStatus = HasTelegramConfigured() ? "ready" : "unconfigured";
            }
        }
    }

    private bool HasTelegramConfigured() =>
        !string.IsNullOrWhiteSpace(_botToken) && !string.IsNullOrWhiteSpace(_chatId);

    public (bool Success, string Message) Start(int intervalSeconds, string? botToken = null, string? chatId = null)
    {
        lock (_stateLock)
        {
            if (!string.IsNullOrWhiteSpace(botToken)) _botToken = botToken.Trim();
            if (!string.IsNullOrWhiteSpace(chatId)) _chatId = chatId.Trim();

            var clamped = Math.Clamp(intervalSeconds <= 0 ? 5 : intervalSeconds, 3, 300);

            // Clean previous stop flag / stale frames
            Directory.CreateDirectory(_jobDir);
            Directory.CreateDirectory(_pendingDir);
            Directory.CreateDirectory(_deliveringDir);
            TryDeleteFile(Path.Combine(_jobDir, "stop.flag"));
            TryDeleteFile(Path.Combine(_jobDir, "capture_now.flag"));
            TryDeleteFile(Path.Combine(_jobDir, "live_frame.jpg"));
            TryDeleteFile(Path.Combine(_jobDir, "live_meta.json"));

            var sessionId = Guid.NewGuid().ToString("N")[..12];
            State.Active = true;
            State.SessionId = sessionId;
            State.IntervalSeconds = clamped;
            State.StartedAt = DateTimeOffset.UtcNow;
            State.LastFrameAt = null;
            State.LastCaptureAt = null;
            State.TelegramDeliveredCount = 0;
            State.TelegramStatus = HasTelegramConfigured() ? "ready" : "unconfigured";
            State.LastError = null;
            _lastUploadedSeq = 0;

            WriteWorkerConfig(sessionId, clamped);

            var (launched, msg) = TryLaunchInteractiveWorker();
            if (!launched)
            {
                State.LastError = msg;
                _logger?.LogWarning("Screen monitor started in pending state: {Message}", msg);
                return (true, $"Monitoring session {sessionId} active; {msg}");
            }

            return (true, $"Screen monitoring started (session {sessionId}, interval {clamped}s).");
        }
    }

    public (bool Success, string Message) Stop()
    {
        lock (_stateLock)
        {
            State.Active = false;
            State.TelegramStatus = "stopped";
            State.LastError = null;

            try
            {
                Directory.CreateDirectory(_jobDir);
                File.WriteAllText(Path.Combine(_jobDir, "stop.flag"), DateTimeOffset.UtcNow.ToString("O"));
            }
            catch { /* ignore */ }

            if (_workerPid > 0)
            {
                try
                {
                    using var proc = Process.GetProcessById(_workerPid);
                    if (!proc.HasExited)
                    {
                        proc.WaitForExit(1500);
                        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
                    }
                }
                catch { /* already exited */ }
                _workerPid = 0;
            }

            while (_telegramQueue.TryDequeue(out var leftover))
            {
                TryDeleteFile(leftover.FilePath);
            }

            return (true, "Screen monitoring stopped.");
        }
    }

    public bool HasPendingOneShot => _oneShotPendingUpload || !_telegramQueue.IsEmpty;

    public (bool Success, string Message) RequestCaptureNow()
    {
        lock (_stateLock)
        {
            try
            {
                Directory.CreateDirectory(_jobDir);
                Directory.CreateDirectory(_pendingDir);
                Directory.CreateDirectory(_deliveringDir);

                if (State.Active)
                {
                    File.WriteAllText(Path.Combine(_jobDir, "capture_now.flag"), DateTimeOffset.UtcNow.ToString("O"));
                    return (true, "On-demand screenshot requested.");
                }

                // Allow standalone instant screenshot even when live stream is NOT active
                var workspaceExe = ResolveWorkspaceExePath();
                if (workspaceExe == null)
                    return (false, "Sentinel.Nex.Workspace.exe not found for desktop screenshot capture.");

                if (string.IsNullOrWhiteSpace(State.SessionId))
                {
                    State.SessionId = $"snap_{Guid.NewGuid():N}"[..12];
                }

                var (ok, _, msg) = LockWorkstationHelper.StartInteractiveProcess(
                    workspaceExe,
                    $"--capture-once \"{_jobDir}\"",
                    _jobDir);
                if (!ok)
                    return (false, msg);

                _oneShotPendingUpload = true;
                return (true, "Standalone desktop screenshot captured; uploading to web console and Telegram.");
            }
            catch (Exception ex)
            {
                return (false, $"Failed to request screenshot: {ex.Message}");
            }
        }
    }

    public async Task TickAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        string hostname,
        CancellationToken ct)
    {
        if (!State.Active && !_oneShotPendingUpload && _telegramQueue.IsEmpty) return;

        if (State.Active)
        {
            EnsureWorkerRunning();
        }
        else if (_oneShotPendingUpload)
        {
            // Give --capture-once a brief moment to flush live_frame.jpg & pending screenshot
            for (int i = 0; i < 10 && !File.Exists(Path.Combine(_jobDir, "live_meta.json")); i++)
            {
                await Task.Delay(150, ct);
            }
        }

        // 1. Upload latest live frame independently (never blocked by Telegram)
        await UploadLatestLiveFrameAsync(firebase, identity, idToken, ct);

        // 2. Ingest pending periodic/on-demand screenshots and dispatch background Telegram worker
        await IngestPendingScreenshotsAsync(firebase, identity, idToken, ct);

        if (!State.Active)
        {
            _oneShotPendingUpload = false;
        }

        if (!_telegramQueue.IsEmpty && Interlocked.CompareExchange(ref _telegramWorkerRunning, 1, 0) == 0)
        {
            _ = Task.Run(() => DrainTelegramQueueAsync(firebase, identity, idToken, hostname, ct), ct);
        }
    }

    private void EnsureWorkerRunning()
    {
        if (_workerPid > 0)
        {
            try
            {
                using var proc = Process.GetProcessById(_workerPid);
                if (!proc.HasExited) return;
            }
            catch { /* process exited */ }
            _workerPid = 0;
        }

        var (ok, msg) = TryLaunchInteractiveWorker();
        if (!ok)
        {
            State.LastError = msg;
        }
        else
        {
            State.LastError = null;
        }
    }

    private (bool Success, string Message) TryLaunchInteractiveWorker()
    {
        var workspaceExe = ResolveWorkspaceExePath();
        if (workspaceExe == null)
            return (false, "Sentinel.Nex.Workspace.exe not found for interactive screen capture.");

        var (ok, pid, msg) = LockWorkstationHelper.StartInteractiveProcess(
            workspaceExe,
            $"--screen-worker \"{_jobDir}\"",
            _jobDir);
        if (ok)
        {
            _workerPid = pid;
        }
        return (ok, msg);
    }

    private static string? ResolveWorkspaceExePath()
    {
        var candidates = new[]
        {
            Path.Combine(Path.GetDirectoryName(Environment.ProcessPath ?? string.Empty) ?? string.Empty, "Sentinel.Nex.Workspace.exe"),
            Path.Combine(AppContext.BaseDirectory, "Sentinel.Nex.Workspace.exe"),
            @"C:\Program Files\Sentinel SOC\Sentinel.Nex.Workspace.exe"
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private void WriteWorkerConfig(string sessionId, int intervalSeconds)
    {
        var cfgJson = JsonSerializer.Serialize(new { SessionId = sessionId, IntervalSeconds = intervalSeconds });
        File.WriteAllText(Path.Combine(_jobDir, "config.json"), cfgJson);
    }

    private async Task UploadLatestLiveFrameAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        CancellationToken ct)
    {
        try
        {
            var metaPath = Path.Combine(_jobDir, "live_meta.json");
            var framePath = Path.Combine(_jobDir, "live_frame.jpg");
            if (!File.Exists(metaPath) || !File.Exists(framePath)) return;

            var meta = JsonSerializer.Deserialize<LiveMeta>(await File.ReadAllTextAsync(metaPath, ct));
            if (meta == null || meta.seq <= _lastUploadedSeq) return;

            var bytes = await File.ReadAllBytesAsync(framePath, ct);
            if (bytes.Length == 0 || bytes.Length > 700_000) return; // keep well under Firestore 1 MiB doc limit

            var b64 = Convert.ToBase64String(bytes);
            await firebase.UploadScreenStreamFrameAsync(
                identity,
                idToken,
                State.SessionId,
                meta.seq,
                b64,
                meta.width,
                meta.height,
                ct);

            _lastUploadedSeq = meta.seq;
            State.LastFrameAt = DateTimeOffset.UtcNow;
            State.LastError = null;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Live frame upload warning");
        }
    }

    private async Task IngestPendingScreenshotsAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        CancellationToken ct)
    {
        if (!Directory.Exists(_pendingDir)) return;

        var files = Directory.GetFiles(_pendingDir, "cap_*.jpg")
            .OrderBy(f => f, StringComparer.Ordinal)
            .ToArray();

        foreach (var file in files)
        {
            if (!State.Active && !_oneShotPendingUpload) break;
            try
            {
                var name = Path.GetFileNameWithoutExtension(file);
                var trigger = name.EndsWith("_on_demand", StringComparison.Ordinal) ? "on_demand" : "periodic";
                var captureId = $"{State.SessionId}_{Guid.NewGuid():N}"[..24];
                var destPath = Path.Combine(_deliveringDir, Path.GetFileName(file));
                File.Move(file, destPath, overwrite: true);

                var configured = HasTelegramConfigured();
                var record = new ScreenCaptureRecord
                {
                    CaptureId = captureId,
                    SessionId = State.SessionId,
                    TriggerType = trigger,
                    CapturedAt = DateTimeOffset.UtcNow,
                    TelegramDeliveryState = configured ? "pending" : "unconfigured"
                };

                State.LastCaptureAt = record.CapturedAt;
                await firebase.UploadScreenCaptureRecordAsync(identity, idToken, record, ct);

                if (configured)
                {
                    _telegramQueue.Enqueue(new PendingTelegramItem { Record = record, FilePath = destPath });
                }
                else
                {
                    TryDeleteFile(destPath);
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed ingesting screenshot file");
            }
        }
    }

    private async Task DrainTelegramQueueAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        string hostname,
        CancellationToken ct)
    {
        try
        {
            while ((State.Active || !_telegramQueue.IsEmpty) && _telegramQueue.TryDequeue(out var item))
            {
                await DeliverOneWithRetryAsync(firebase, identity, idToken, hostname, item, ct);
                TryDeleteFile(item.FilePath);
            }
        }
        finally
        {
            Interlocked.Exchange(ref _telegramWorkerRunning, 0);
        }
    }

    private async Task DeliverOneWithRetryAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        string hostname,
        PendingTelegramItem item,
        CancellationToken ct)
    {
        var token = _botToken;
        var chatId = _chatId;
        if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(chatId))
        {
            item.Record.TelegramDeliveryState = "unconfigured";
            await SafeUploadCaptureRecordAsync(firebase, identity, idToken, item.Record, ct);
            return;
        }

        int[] backoffMs = { 2000, 5000, 15000 };
        for (int attempt = 0; attempt <= backoffMs.Length; attempt++)
        {
            if (!State.Active || ct.IsCancellationRequested) return;

            item.Record.TelegramDeliveryState = attempt == 0 ? "delivering" : "retrying";
            item.Record.RetryCount = attempt;
            State.TelegramStatus = item.Record.TelegramDeliveryState;
            await SafeUploadCaptureRecordAsync(firebase, identity, idToken, item.Record, ct);

            var (ok, messageId, error) = await SendTelegramPhotoAsync(token, chatId, item.FilePath, hostname, item.Record, ct);
            if (ok && !string.IsNullOrWhiteSpace(messageId))
            {
                item.Record.TelegramDeliveryState = "delivered";
                item.Record.TelegramMessageId = messageId;
                item.Record.ErrorMessage = null;
                State.TelegramStatus = "delivered";
                State.TelegramDeliveredCount++;
                await SafeUploadCaptureRecordAsync(firebase, identity, idToken, item.Record, ct);
                return;
            }

            item.Record.ErrorMessage = error;
            if (attempt < backoffMs.Length)
            {
                await Task.Delay(backoffMs[attempt], ct);
            }
        }

        item.Record.TelegramDeliveryState = "failed";
        State.TelegramStatus = "error";
        await SafeUploadCaptureRecordAsync(firebase, identity, idToken, item.Record, ct);
    }

    public async Task<(bool Ok, string? MessageId, string? Error)> SendTelegramPhotoAsync(
        string botToken,
        string chatId,
        string filePath,
        string hostname,
        ScreenCaptureRecord record,
        CancellationToken ct)
    {
        try
        {
            var bytes = await File.ReadAllBytesAsync(filePath, ct);
            using var form = new MultipartFormDataContent();
            form.Add(new StringContent(chatId), "chat_id");
            var caption = $"Sentinel SOC Monitor | {hostname} | {record.TriggerType} | {record.CapturedAt:HH:mm:ss} UTC";
            form.Add(new StringContent(caption), "caption");

            var photoContent = new ByteArrayContent(bytes);
            photoContent.Headers.ContentType = new MediaTypeHeaderValue("image/jpeg");
            form.Add(photoContent, "photo", Path.GetFileName(filePath));

            var url = $"https://api.telegram.org/bot{botToken}/sendPhoto";
            using var resp = await _telegramHttp.PostAsync(url, form, ct);
            var body = await resp.Content.ReadAsStringAsync(ct);

            if (!resp.IsSuccessStatusCode)
                return (false, null, $"Telegram HTTP {(int)resp.StatusCode}");

            using var doc = JsonDocument.Parse(body);
            var ok = doc.RootElement.TryGetProperty("ok", out var okEl) && okEl.GetBoolean();
            if (!ok)
            {
                var desc = doc.RootElement.TryGetProperty("description", out var dEl) ? dEl.GetString() : "Telegram ok=false";
                return (false, null, desc);
            }

            string? msgId = null;
            if (doc.RootElement.TryGetProperty("result", out var resEl) &&
                resEl.TryGetProperty("message_id", out var idEl))
            {
                msgId = idEl.GetRawText();
            }

            return (true, msgId, null);
        }
        catch (Exception ex)
        {
            return (false, null, ex.Message);
        }
    }

    private static async Task SafeUploadCaptureRecordAsync(
        FirebaseClient firebase,
        AgentIdentity identity,
        string idToken,
        ScreenCaptureRecord record,
        CancellationToken ct)
    {
        try
        {
            await firebase.UploadScreenCaptureRecordAsync(identity, idToken, record, ct);
        }
        catch { /* best effort */ }
    }

    private static void TryDeleteFile(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { /* ignore */ }
    }

    public void Dispose() => _telegramHttp.Dispose();
}
