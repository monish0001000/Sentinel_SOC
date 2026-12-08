using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Sentinel.Agent.Core.Firebase;
using Windows.Devices.Enumeration;
using Windows.Media.Capture;
using Windows.Media.MediaProperties;
using Windows.Storage.Streams;

namespace Sentinel.Agent.Core.Security;

public sealed class UnlockWatchJob
{
    public string JobId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string Hostname { get; set; } = string.Empty;
    public string PolicyId { get; set; } = string.Empty;
    public string TelegramBotToken { get; set; } = string.Empty;
    public string TelegramChatId { get; set; } = string.Empty;
    public int PhotoCount { get; set; } = 3;
    public string ResultsDirectory { get; set; } = string.Empty;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class UnlockWatchResult
{
    public string AlertId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string PolicyId { get; set; } = string.Empty;
    public DateTimeOffset UnlockedAtUtc { get; set; }
    public int PhotosRequested { get; set; }
    public int PhotosCaptured { get; set; }
    public int PhotosSentToTelegram { get; set; }
    public string DiagnosticMessage { get; set; } = string.Empty;
}

public static class UnlockSecurityMonitor
{
    private const uint DESKTOP_READOBJECTS = 0x0001;
    private const int UOI_NAME = 2;

    public static async Task<int> RunWatchJobFromFileAsync(string jobFilePath, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return 1;

        UnlockWatchJob? job;
        try
        {
            var json = await File.ReadAllTextAsync(jobFilePath, ct);
            try { File.Delete(jobFilePath); } catch { }
            job = JsonSerializer.Deserialize<UnlockWatchJob>(json);
        }
        catch
        {
            return 1;
        }

        if (job == null || string.IsNullOrWhiteSpace(job.TelegramBotToken) || string.IsNullOrWhiteSpace(job.TelegramChatId))
            return 1;

        // Wait briefly for LockWorkStation to engage the Winlogon desktop, then observe unlock.
        var sawLockedDesktop = false;
        var deadline = DateTimeOffset.UtcNow.AddHours(24);
        var waitLockDeadline = DateTimeOffset.UtcNow.AddSeconds(15);

        while (!ct.IsCancellationRequested && DateTimeOffset.UtcNow < deadline)
        {
            var lockedNow = IsWorkstationLocked();
            if (lockedNow)
            {
                sawLockedDesktop = true;
            }
            else if (sawLockedDesktop)
            {
                break;
            }
            else if (DateTimeOffset.UtcNow > waitLockDeadline)
            {
                // If Windows immediately stayed unlocked or user canceled fast, stop watching cleanly.
                return 0;
            }

            await Task.Delay(350, ct);
        }

        if (ct.IsCancellationRequested || !sawLockedDesktop)
            return 0;

        var unlockedAt = DateTimeOffset.UtcNow;
        var photoCount = Math.Clamp(job.PhotoCount <= 0 ? 3 : job.PhotoCount, 1, 5);
        var (photos, camMsg) = await CaptureWebcamPhotosAsync(photoCount, ct);

        int sent = 0;
        var deliveryNotes = new List<string>();

        using var tg = new TelegramAlertClient();
        var summaryText =
            $"Sentinel SOC Unlock Alert\n" +
            $"Host: {job.Hostname}\n" +
            $"Endpoint: {job.EndpointId[..Math.Min(12, job.EndpointId.Length)]}\n" +
            $"Unlocked At (local): {unlockedAt.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz}\n" +
            $"Trigger: Unlocked after remote admin lock ({job.PolicyId[..Math.Min(12, job.PolicyId.Length)]})\n" +
            $"Camera: {photos.Count}/{photoCount} captured ({camMsg})";

        var (_, msgNote) = await tg.SendMessageAsync(job.TelegramBotToken, job.TelegramChatId, summaryText, ct);
        deliveryNotes.Add(msgNote);

        for (int i = 0; i < photos.Count; i++)
        {
            var caption = $"[{job.Hostname}] Post-Lock Unlock Photo {i + 1}/{photos.Count} · {unlockedAt.ToLocalTime():HH:mm:ss}";
            var (ok, photoNote) = await tg.SendPhotoAsync(
                job.TelegramBotToken,
                job.TelegramChatId,
                photos[i],
                $"sentinel_unlock_{job.Hostname}_{i + 1}.jpg",
                caption,
                ct);
            if (ok) sent++;
            deliveryNotes.Add(photoNote);
        }

        if (!string.IsNullOrWhiteSpace(job.ResultsDirectory))
        {
            try
            {
                Directory.CreateDirectory(job.ResultsDirectory);
                var result = new UnlockWatchResult
                {
                    AlertId = $"unlock_{unlockedAt.ToUnixTimeMilliseconds()}_{Guid.NewGuid():N}"[..32],
                    EndpointId = job.EndpointId,
                    PolicyId = job.PolicyId,
                    UnlockedAtUtc = unlockedAt,
                    PhotosRequested = photoCount,
                    PhotosCaptured = photos.Count,
                    PhotosSentToTelegram = sent,
                    DiagnosticMessage = $"{camMsg} | {string.Join(" ; ", deliveryNotes)}"
                };
                var outFile = Path.Combine(job.ResultsDirectory, $"{result.AlertId}.json");
                await File.WriteAllTextAsync(outFile, JsonSerializer.Serialize(result), ct);
            }
            catch
            {
                // Best effort
            }
        }

        return 0;
    }

    public static async Task<(List<byte[]> Photos, string Message)> CaptureWebcamPhotosAsync(int count, CancellationToken ct)
    {
        var photos = new List<byte[]>();
        try
        {
            var devices = await DeviceInformation.FindAllAsync(DeviceClass.VideoCapture);
            if (devices == null || devices.Count == 0)
            {
                return (photos, "No webcam video capture device found.");
            }

            var target = devices[0];
            using var mediaCapture = new MediaCapture();
            var settings = new MediaCaptureInitializationSettings
            {
                VideoDeviceId = target.Id,
                StreamingCaptureMode = StreamingCaptureMode.Video
            };
            await mediaCapture.InitializeAsync(settings);

            // Allow auto-exposure a brief moment to settle
            await Task.Delay(450, ct);

            for (int i = 0; i < count; i++)
            {
                ct.ThrowIfCancellationRequested();
                using var mem = new InMemoryRandomAccessStream();
                await mediaCapture.CapturePhotoToStreamAsync(ImageEncodingProperties.CreateJpeg(), mem);
                mem.Seek(0);
                using var netStream = mem.AsStreamForRead();
                using var copy = new MemoryStream();
                await netStream.CopyToAsync(copy, ct);
                var bytes = copy.ToArray();
                if (bytes.Length > 0)
                    photos.Add(bytes);

                if (i + 1 < count)
                    await Task.Delay(700, ct);
            }

            return (photos, $"Captured {photos.Count} photo(s) from '{target.Name}'.");
        }
        catch (Exception ex)
        {
            return (photos, $"Camera capture warning: {ex.Message}");
        }
    }

    private static bool IsWorkstationLocked()
    {
        IntPtr hDesktop = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
        if (hDesktop == IntPtr.Zero)
        {
            // When locked onto the secure Winlogon desktop, OpenInputDesktop fails for standard interactive tokens.
            return true;
        }

        try
        {
            var buf = new byte[256];
            if (GetUserObjectInformationW(hDesktop, UOI_NAME, buf, (uint)buf.Length, out uint needed))
            {
                int len = (int)Math.Min(needed, (uint)buf.Length);
                string name = Encoding.Unicode.GetString(buf, 0, len).TrimEnd('\0');
                return !string.Equals(name, "Default", StringComparison.OrdinalIgnoreCase);
            }
            return true;
        }
        finally
        {
            CloseDesktop(hDesktop);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformationW(
        IntPtr hObj,
        int nIndex,
        byte[] pvInfo,
        uint nLength,
        out uint lpnLengthNeeded);
}
