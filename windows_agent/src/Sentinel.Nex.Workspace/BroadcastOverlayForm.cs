using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;

namespace Sentinel.Nex.Workspace;

internal sealed class BroadcastStateDto
{
    public string BroadcastId { get; set; } = string.Empty;
    public string MediaType { get; set; } = "text";
    public string Title { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string LocalMediaPath { get; set; } = string.Empty;
}

internal sealed class BroadcastOverlayForm : Form
{
    [DllImport("winmm.dll", CharSet = CharSet.Unicode)]
    private static extern int mciSendString(string command, StringBuilder? buffer, int bufferSize, IntPtr hwndCallback);

    private readonly string _stopFlagPath;
    private readonly System.Windows.Forms.Timer _pollTimer;
    private string? _mciAlias;
    private NotifyIcon? _notifyIcon;

    public BroadcastOverlayForm(string statePath)
    {
        var dir = Path.GetDirectoryName(statePath) ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SentinelSOC", "broadcast");
        _stopFlagPath = Path.Combine(dir, "stop_broadcast.flag");

        BroadcastStateDto state;
        try
        {
            state = JsonSerializer.Deserialize<BroadcastStateDto>(File.ReadAllText(statePath)) ?? new BroadcastStateDto();
        }
        catch
        {
            state = new BroadcastStateDto { Title = "SENTINEL SYSTEM ALERT", Message = "Administrator broadcast active." };
        }

        Text = state.Title;
        BackColor = Color.Black;
        ForeColor = Color.White;
        TopMost = true;
        ShowInTaskbar = false;

        var type = (state.MediaType ?? "text").ToLowerInvariant();
        if (type == "text")
        {
            // System-level notification toast + prominent topmost alert banner
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(560, 260);
            BackColor = Color.FromArgb(15, 23, 42);
            BuildTextBanner(state);
            ShowSystemBalloon(state.Title, state.Message);
        }
        else if (type == "image")
        {
            // Forced fullscreen borderless image alert (no user double-tap needed)
            FormBorderStyle = FormBorderStyle.None;
            WindowState = FormWindowState.Maximized;
            BuildFullscreenImage(state);
        }
        else if (type == "audio")
        {
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(520, 200);
            BackColor = Color.FromArgb(127, 29, 29);
            BuildAudioBanner(state);
            StartMciAudio(state.LocalMediaPath);
        }
        else if (type == "video")
        {
            // Forced fullscreen video alert
            FormBorderStyle = FormBorderStyle.None;
            WindowState = FormWindowState.Maximized;
            BuildFullscreenVideo(state);
        }

        _pollTimer = new System.Windows.Forms.Timer { Interval = 250 };
        _pollTimer.Tick += (_, _) =>
        {
            if (File.Exists(_stopFlagPath))
            {
                CloseCleanly();
            }
        };
        _pollTimer.Start();
    }

    private void BuildTextBanner(BroadcastStateDto state)
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(24) };
        var header = new Label
        {
            Dock = DockStyle.Top,
            Height = 36,
            Text = $"SYSTEM ALERT · {state.Title}",
            ForeColor = Color.FromArgb(248, 113, 113),
            Font = new Font("Segoe UI", 13f, FontStyle.Bold)
        };
        var body = new Label
        {
            Dock = DockStyle.Fill,
            Text = state.Message,
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 11.5f, FontStyle.Regular)
        };
        var closeBtn = new Button
        {
            Dock = DockStyle.Bottom,
            Height = 36,
            Text = "Acknowledge",
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(30, 41, 59),
            ForeColor = Color.White
        };
        closeBtn.Click += (_, _) => CloseCleanly();

        panel.Controls.Add(body);
        panel.Controls.Add(header);
        panel.Controls.Add(closeBtn);
        Controls.Add(panel);
    }

    private void BuildFullscreenImage(BroadcastStateDto state)
    {
        if (!string.IsNullOrWhiteSpace(state.Title) || !string.IsNullOrWhiteSpace(state.Message))
        {
            var bar = new Label
            {
                Dock = DockStyle.Top,
                Height = 44,
                BackColor = Color.FromArgb(185, 28, 28),
                ForeColor = Color.White,
                Font = new Font("Segoe UI", 12f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleCenter,
                Text = string.IsNullOrWhiteSpace(state.Message) ? state.Title : $"{state.Title} — {state.Message}"
            };
            Controls.Add(bar);
        }

        var pb = new PictureBox
        {
            Dock = DockStyle.Fill,
            SizeMode = PictureBoxSizeMode.Zoom,
            BackColor = Color.Black
        };
        if (!string.IsNullOrWhiteSpace(state.LocalMediaPath) && File.Exists(state.LocalMediaPath))
        {
            using var fs = new FileStream(state.LocalMediaPath, FileMode.Open, FileAccess.Read);
            pb.Image = Image.FromStream(fs);
        }
        Controls.Add(pb);
        pb.BringToFront();
    }

    private void BuildAudioBanner(BroadcastStateDto state)
    {
        var lbl = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            Text = $"🔊 SYSTEM AUDIO ALERT\n\n{state.Title}\n{state.Message}"
        };
        Controls.Add(lbl);
    }

    private void BuildFullscreenVideo(BroadcastStateDto state)
    {
        var videoPanel = new Panel { Dock = DockStyle.Fill, BackColor = Color.Black };
        Controls.Add(videoPanel);
        Load += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(state.LocalMediaPath) || !File.Exists(state.LocalMediaPath)) return;
            _mciAlias = "sentinelvid";
            mciSendString($"open \"{state.LocalMediaPath}\" type mpegvideo alias {_mciAlias}", null, 0, IntPtr.Zero);
            mciSendString($"window {_mciAlias} handle {videoPanel.Handle}", null, 0, IntPtr.Zero);
            mciSendString($"put {_mciAlias} destination at 0 0 {videoPanel.Width} {videoPanel.Height}", null, 0, IntPtr.Zero);
            mciSendString($"play {_mciAlias} repeat", null, 0, IntPtr.Zero);
        };
    }

    private void StartMciAudio(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return;
        _mciAlias = "sentinelaudio";
        mciSendString($"open \"{path}\" alias {_mciAlias}", null, 0, IntPtr.Zero);
        mciSendString($"play {_mciAlias} repeat", null, 0, IntPtr.Zero);
    }

    private void ShowSystemBalloon(string title, string message)
    {
        try
        {
            _notifyIcon = new NotifyIcon
            {
                Icon = SystemIcons.Warning,
                Visible = true,
                BalloonTipTitle = title,
                BalloonTipText = string.IsNullOrWhiteSpace(message) ? title : message,
                BalloonTipIcon = ToolTipIcon.Warning
            };
            _notifyIcon.ShowBalloonTip(8000);
        }
        catch { /* ignore */ }
    }

    private void CloseCleanly()
    {
        _pollTimer.Stop();
        if (!string.IsNullOrEmpty(_mciAlias))
        {
            mciSendString($"stop {_mciAlias}", null, 0, IntPtr.Zero);
            mciSendString($"close {_mciAlias}", null, 0, IntPtr.Zero);
            _mciAlias = null;
        }
        _notifyIcon?.Dispose();
        _notifyIcon = null;
        Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!string.IsNullOrEmpty(_mciAlias))
        {
            mciSendString($"stop {_mciAlias}", null, 0, IntPtr.Zero);
            mciSendString($"close {_mciAlias}", null, 0, IntPtr.Zero);
            _mciAlias = null;
        }
        _notifyIcon?.Dispose();
        base.OnFormClosing(e);
    }
}
