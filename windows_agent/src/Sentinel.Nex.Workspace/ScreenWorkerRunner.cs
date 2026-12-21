using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Text.Json;
using System.Windows.Forms;

namespace Sentinel.Nex.Workspace;

internal sealed class ScreenWorkerConfig
{
    public string SessionId { get; set; } = string.Empty;
    public int IntervalSeconds { get; set; } = 5;
}

internal static class ScreenWorkerRunner
{
    private static readonly ImageCodecInfo? JpegCodec =
        ImageCodecInfo.GetImageEncoders().FirstOrDefault(c => c.FormatID == ImageFormat.Jpeg.Guid);

    public static void Run(string jobDir)
    {
        Directory.CreateDirectory(jobDir);
        var pendingDir = Path.Combine(jobDir, "pending_screenshots");
        Directory.CreateDirectory(pendingDir);

        var stopFlagPath = Path.Combine(jobDir, "stop.flag");
        if (File.Exists(stopFlagPath))
        {
            return;
        }

        var lastLiveCapture = DateTimeOffset.MinValue;
        var lastPeriodicCapture = DateTimeOffset.UtcNow;
        var seq = 0;

        while (!File.Exists(stopFlagPath))
        {
            Application.DoEvents();

            var cfg = ReadConfig(jobDir);
            var intervalSec = Math.Clamp(cfg.IntervalSeconds, 3, 300);
            var now = DateTimeOffset.UtcNow;

            var captureNowFlag = Path.Combine(jobDir, "capture_now.flag");
            var onDemandRequested = File.Exists(captureNowFlag);
            if (onDemandRequested)
            {
                try { File.Delete(captureNowFlag); } catch { /* ignore */ }
            }

            var periodicDue = (now - lastPeriodicCapture).TotalSeconds >= intervalSec;
            var liveDue = (now - lastLiveCapture).TotalMilliseconds >= 350;

            if (liveDue || onDemandRequested || periodicDue)
            {
                try
                {
                    using var screenBmp = CapturePrimaryScreen();
                    if (screenBmp != null)
                    {
                        if (liveDue || onDemandRequested)
                        {
                            seq++;
                            WriteLiveFrame(jobDir, screenBmp, cfg.SessionId, seq);
                            lastLiveCapture = now;
                        }

                        if (onDemandRequested)
                        {
                            WritePendingScreenshot(pendingDir, screenBmp, now, "on_demand");
                        }
                        else if (periodicDue)
                        {
                            WritePendingScreenshot(pendingDir, screenBmp, now, "periodic");
                            lastPeriodicCapture = now;
                        }
                    }
                }
                catch
                {
                    // Desktop may be temporarily unavailable (e.g. UAC / lock screen); continue loop until stop.flag
                }
            }

            Thread.Sleep(100);
        }
    }

    public static void CaptureOnce(string jobDir)
    {
        Directory.CreateDirectory(jobDir);
        var pendingDir = Path.Combine(jobDir, "pending_screenshots");
        Directory.CreateDirectory(pendingDir);
        var cfg = ReadConfig(jobDir);
        using var screenBmp = CapturePrimaryScreen();
        if (screenBmp == null) return;
        var now = DateTimeOffset.UtcNow;
        var seq = (int)(now.ToUnixTimeMilliseconds() % 1_000_000);
        WriteLiveFrame(jobDir, screenBmp, string.IsNullOrWhiteSpace(cfg.SessionId) ? "oneshot" : cfg.SessionId, seq);
        WritePendingScreenshot(pendingDir, screenBmp, now, "on_demand");
    }

    private static Form CreateIndicatorForm()
    {
        var screen = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 720);
        var form = new Form
        {
            FormBorderStyle = FormBorderStyle.None,
            StartPosition = FormStartPosition.Manual,
            TopMost = true,
            ShowInTaskbar = false,
            Width = 250,
            Height = 28,
            BackColor = Color.FromArgb(15, 23, 42),
            Opacity = 0.88,
            Location = new Point(Math.Max(8, screen.Right - 262), Math.Max(8, screen.Top + 12))
        };

        var label = new Label
        {
            Dock = DockStyle.Fill,
            Text = "● SENTINEL SCREEN MONITOR ACTIVE",
            ForeColor = Color.FromArgb(52, 211, 153),
            Font = new Font("Segoe UI", 8.25f, FontStyle.Bold),
            TextAlign = ContentAlignment.MiddleCenter
        };
        form.Controls.Add(label);
        return form;
    }

    private static ScreenWorkerConfig ReadConfig(string jobDir)
    {
        try
        {
            var path = Path.Combine(jobDir, "config.json");
            if (File.Exists(path))
            {
                var cfg = JsonSerializer.Deserialize<ScreenWorkerConfig>(File.ReadAllText(path));
                if (cfg != null) return cfg;
            }
        }
        catch { /* ignore */ }
        return new ScreenWorkerConfig();
    }

    private static Bitmap? CapturePrimaryScreen()
    {
        var bounds = Screen.PrimaryScreen?.Bounds ?? Rectangle.Empty;
        if (bounds.Width <= 0 || bounds.Height <= 0)
            return null;

        var bmp = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(bmp);
        g.CopyFromScreen(bounds.Location, Point.Empty, bounds.Size);
        return bmp;
    }

    private static void WriteLiveFrame(string jobDir, Bitmap source, string sessionId, int seq)
    {
        using var scaled = ScaleBitmap(source, 960);
        var tmpJpg = Path.Combine(jobDir, "live_frame.jpg.tmp");
        var dstJpg = Path.Combine(jobDir, "live_frame.jpg");
        SaveJpeg(scaled, tmpJpg, 52L);
        File.Move(tmpJpg, dstJpg, overwrite: true);

        var metaTmp = Path.Combine(jobDir, "live_meta.json.tmp");
        var metaDst = Path.Combine(jobDir, "live_meta.json");
        var metaJson = JsonSerializer.Serialize(new
        {
            sessionId,
            seq,
            width = scaled.Width,
            height = scaled.Height,
            capturedAtUtc = DateTimeOffset.UtcNow
        });
        File.WriteAllText(metaTmp, metaJson);
        File.Move(metaTmp, metaDst, overwrite: true);
    }

    private static void WritePendingScreenshot(string pendingDir, Bitmap source, DateTimeOffset now, string trigger)
    {
        using var scaled = ScaleBitmap(source, 1440);
        var fileName = $"cap_{now.ToUnixTimeMilliseconds()}_{trigger}.jpg";
        var tmp = Path.Combine(pendingDir, fileName + ".tmp");
        var dst = Path.Combine(pendingDir, fileName);
        SaveJpeg(scaled, tmp, 72L);
        File.Move(tmp, dst, overwrite: true);
    }

    private static Bitmap ScaleBitmap(Bitmap source, int maxWidth)
    {
        if (source.Width <= maxWidth)
        {
            return new Bitmap(source);
        }

        var ratio = (double)maxWidth / source.Width;
        var targetH = Math.Max(1, (int)Math.Round(source.Height * ratio));
        var scaled = new Bitmap(maxWidth, targetH, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(scaled);
        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        g.DrawImage(source, 0, 0, maxWidth, targetH);
        return scaled;
    }

    private static void SaveJpeg(Bitmap bmp, string path, long quality)
    {
        if (JpegCodec == null)
        {
            bmp.Save(path, ImageFormat.Jpeg);
            return;
        }
        using var encParams = new EncoderParameters(1);
        encParams.Param[0] = new EncoderParameter(Encoder.Quality, quality);
        bmp.Save(path, JpegCodec, encParams);
    }
}
