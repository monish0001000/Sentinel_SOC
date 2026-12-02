using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Text.Json;
using System.Windows.Forms;
using Sentinel.Agent.Core.Nex;

namespace Sentinel.Nex.Workspace;

public sealed class WorkspaceForm : Form
{
    private readonly string _statePath;
    private readonly string _updateBannerPath;
    private readonly Label _titleLabel;
    private readonly Label _bannerLabel;
    private readonly Label _metaLabel;
    private readonly Label _clockLabel;
    private readonly Label _statusToast;
    private readonly TextBox _searchBox;
    private readonly FlowLayoutPanel _tilesPanel;
    private readonly FlowLayoutPanel _pinnedBar;
    private readonly Button _updateBadge;
    private readonly Button _recoveryButton;
    private readonly System.Windows.Forms.Timer _refreshTimer;
    private readonly KioskKeyboardGuard _keyboardGuard = new();
    private readonly Mutex _kioskMutex;

    private NexWorkspaceStateFile _state = new() { Mode = "protected" };
    private string _lastStateStamp = string.Empty;
    private string _updateUrl = string.Empty;
    private bool _allowClose;

    public WorkspaceForm(string statePath)
    {
        _statePath = statePath;
        _updateBannerPath = Path.Combine(
            Path.GetDirectoryName(statePath) ?? Path.GetTempPath(),
            "update_available.json");

        Text = "Sentinel NEX — Protected Desktop";
        FormBorderStyle = FormBorderStyle.None;
        WindowState = FormWindowState.Maximized;
        BackColor = Color.FromArgb(11, 17, 32);
        ForeColor = Color.FromArgb(241, 245, 249);
        StartPosition = FormStartPosition.CenterScreen;
        DoubleBuffered = true;
        _kioskMutex = new Mutex(true, @"Global\SentinelNexWorkspaceForm");
        _keyboardGuard.Enable();

        // Top Controlled Environment Header
        var header = new Panel
        {
            Dock = DockStyle.Top,
            Height = 76,
            BackColor = Color.FromArgb(15, 23, 42),
            Padding = new Padding(28, 12, 28, 10)
        };
        header.Paint += (_, e) =>
        {
            using var pen = new Pen(Color.FromArgb(30, 41, 59), 1);
            e.Graphics.DrawLine(pen, 0, header.Height - 1, header.Width, header.Height - 1);
        };

        _titleLabel = new Label
        {
            Text = "SENTINEL NEX · PROTECTED ENVIRONMENT",
            Font = new Font("Segoe UI Semibold", 15, FontStyle.Bold),
            ForeColor = Color.FromArgb(56, 189, 248),
            AutoSize = true,
            Location = new Point(28, 12)
        };

        _metaLabel = new Label
        {
            Text = "Initializing managed Windows desktop...",
            Font = new Font("Segoe UI", 9f),
            ForeColor = Color.FromArgb(148, 163, 184),
            AutoSize = true,
            Location = new Point(28, 42)
        };

        _statusToast = new Label
        {
            Text = string.Empty,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(52, 211, 153),
            AutoSize = true,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(Width - 420, 24)
        };

        header.Controls.Add(_titleLabel);
        header.Controls.Add(_metaLabel);
        header.Controls.Add(_statusToast);

        // Compliance Notice Ribbon
        var bannerPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 40,
            BackColor = Color.FromArgb(23, 37, 84),
            Padding = new Padding(28, 8, 28, 8)
        };
        _bannerLabel = new Label
        {
            Text = "This workstation is protected by Sentinel NEX. Only administrator-approved applications are available.",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(191, 219, 254),
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        bannerPanel.Controls.Add(_bannerLabel);

        // Main Desktop Workspace Canvas
        _tilesPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            Padding = new Padding(32, 28, 32, 28),
            BackColor = Color.FromArgb(11, 17, 32)
        };

        // Windows-Style Bottom Taskbar
        var taskbar = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 62,
            BackColor = Color.FromArgb(17, 24, 39),
            Padding = new Padding(20, 10, 20, 10)
        };
        taskbar.Paint += (_, e) =>
        {
            using var pen = new Pen(Color.FromArgb(51, 65, 85), 1);
            e.Graphics.DrawLine(pen, 0, 0, taskbar.Width, 0);
        };

        var startPill = new Label
        {
            Text = "◆ SENTINEL NEX",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(56, 189, 248),
            BackColor = Color.FromArgb(30, 41, 59),
            TextAlign = ContentAlignment.MiddleCenter,
            Size = new Size(146, 38),
            Location = new Point(16, 12)
        };

        _searchBox = new TextBox
        {
            Location = new Point(176, 15),
            Width = 230,
            Height = 32,
            BackColor = Color.FromArgb(30, 41, 59),
            ForeColor = Color.FromArgb(241, 245, 249),
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 9.5f),
            PlaceholderText = "Search approved apps..."
        };
        _searchBox.TextChanged += (_, _) => RebuildTiles();

        _pinnedBar = new FlowLayoutPanel
        {
            Location = new Point(420, 11),
            Height = 40,
            Width = 480,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            BackColor = Color.Transparent,
            WrapContents = false
        };

        _updateBadge = new Button
        {
            Text = "UPDATE AVAILABLE",
            Visible = false,
            Width = 178,
            Height = 36,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(Width - 520, 13),
            BackColor = Color.FromArgb(217, 119, 6),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _updateBadge.FlatAppearance.BorderSize = 0;
        _updateBadge.Click += OnUpdateBadgeClick;

        _recoveryButton = new Button
        {
            Text = "Local Recovery",
            Width = 138,
            Height = 36,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(Width - 332, 13),
            BackColor = Color.FromArgb(30, 41, 59),
            ForeColor = Color.FromArgb(226, 232, 240),
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Cursor = Cursors.Hand
        };
        _recoveryButton.FlatAppearance.BorderColor = Color.FromArgb(71, 85, 105);
        _recoveryButton.Click += OnEmergencyRecoveryClick;

        _clockLabel = new Label
        {
            Text = DateTime.Now.ToString("HH:mm:ss\nddd dd MMM"),
            Font = new Font("Consolas", 9f, FontStyle.Bold),
            ForeColor = Color.FromArgb(203, 213, 225),
            TextAlign = ContentAlignment.MiddleRight,
            Size = new Size(165, 42),
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(Width - 182, 10)
        };

        taskbar.Controls.Add(startPill);
        taskbar.Controls.Add(_searchBox);
        taskbar.Controls.Add(_pinnedBar);
        taskbar.Controls.Add(_updateBadge);
        taskbar.Controls.Add(_recoveryButton);
        taskbar.Controls.Add(_clockLabel);

        Controls.Add(_tilesPanel);
        Controls.Add(bannerPanel);
        Controls.Add(header);
        Controls.Add(taskbar);

        FormClosing += (_, e) =>
        {
            if (!_allowClose && string.Equals(_state.Mode, "protected", StringComparison.OrdinalIgnoreCase))
            {
                e.Cancel = true;
            }
        };

        LoadStateAndRender(force: true);
        RefreshUpdateBanner();

        _refreshTimer = new System.Windows.Forms.Timer { Interval = 2000 };
        _refreshTimer.Tick += (_, _) =>
        {
            _clockLabel.Text = DateTime.Now.ToString("HH:mm:ss\nddd dd MMM");
            LoadStateAndRender(force: false);
            RefreshUpdateBanner();
        };
        _refreshTimer.Start();
    }

    private void LoadStateAndRender(bool force)
    {
        try
        {
            if (!File.Exists(_statePath)) return;
            var raw = File.ReadAllText(_statePath);
            if (!force && raw == _lastStateStamp) return;

            var parsed = JsonSerializer.Deserialize<NexWorkspaceStateFile>(raw, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });
            if (parsed == null) return;

            _lastStateStamp = raw;
            _state = parsed;

            if (!string.Equals(_state.Mode, "protected", StringComparison.OrdinalIgnoreCase))
            {
                _allowClose = true;
                Close();
                return;
            }

            _titleLabel.Text = string.IsNullOrWhiteSpace(_state.Restrictions.KioskTitle)
                ? "SENTINEL NEX · PROTECTED ENVIRONMENT"
                : _state.Restrictions.KioskTitle.ToUpperInvariant();
            _bannerLabel.Text = string.IsNullOrWhiteSpace(_state.Restrictions.BannerMessage)
                ? "Protected Windows Desktop active. Unauthorized applications are restricted."
                : _state.Restrictions.BannerMessage;

            var restrictionTags = new List<string>();
            if (_state.Restrictions.BlockUsbStorage) restrictionTags.Add("USB Storage Blocked");
            if (_state.Restrictions.DisableControlPanel) restrictionTags.Add("Settings Restricted");
            if (_state.Restrictions.DisableTaskManager) restrictionTags.Add("TaskMgr Off");

            _metaLabel.Text = $"Workstation: {_state.Hostname} · Policy v{_state.PolicyVersion} ({_state.PolicyId}) · Enforcement: {_state.EnforcementMethod}" +
                              (restrictionTags.Count > 0 ? $" · [{string.Join(", ", restrictionTags)}]" : "");
            _recoveryButton.Visible = _state.Restrictions.AllowLocalRecovery;

            RebuildTiles();
        }
        catch
        {
            // Keep existing tiles if file is mid-write
        }
    }

    private void RefreshUpdateBanner()
    {
        try
        {
            if (!File.Exists(_updateBannerPath))
            {
                _updateBadge.Visible = false;
                return;
            }
            using var doc = JsonDocument.Parse(File.ReadAllText(_updateBannerPath));
            var root = doc.RootElement;
            var avail = root.TryGetProperty("availableVersion", out var av) ? av.GetString() : "";
            var installed = root.TryGetProperty("installedVersion", out var iv) ? iv.GetString() : "";
            _updateUrl = root.TryGetProperty("downloadUrl", out var du) ? du.GetString() ?? "" : "";

            if (!string.IsNullOrWhiteSpace(avail))
            {
                _updateBadge.Text = $"UPDATE v{avail} AVAILABLE";
                _updateBadge.Visible = true;
                _statusToast.Text = $"Installed v{installed} → Available v{avail}";
            }
        }
        catch
        {
            _updateBadge.Visible = false;
        }
    }

    private void OnUpdateBadgeClick(object? sender, EventArgs e)
    {
        MessageBox.Show(
            "A newer Sentinel Agent release is available. Your administrator can initiate a verified update from Sentinel SOC Releases & Device Control.",
            "Sentinel NEX Update Available",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private void RebuildTiles()
    {
        _tilesPanel.SuspendLayout();
        _tilesPanel.Controls.Clear();
        _pinnedBar.Controls.Clear();

        var filter = _searchBox.Text.Trim();
        var nowLocal = DateTimeOffset.Now;
        var visibleApproved = _state.Apps
            .Where(a => a.Visible && a.Allowed && !a.Blocked)
            .OrderBy(a => a.Order)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        foreach (var pinned in visibleApproved.Take(5))
        {
            var pBtn = new Button
            {
                Text = pinned.Name.Length > 14 ? pinned.Name[..14] + "…" : pinned.Name,
                Height = 36,
                AutoSize = true,
                BackColor = Color.FromArgb(30, 41, 59),
                ForeColor = Color.FromArgb(226, 232, 240),
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                Margin = new Padding(4, 2, 4, 2),
                Cursor = Cursors.Hand
            };
            pBtn.FlatAppearance.BorderColor = Color.FromArgb(51, 65, 85);
            pBtn.Click += (_, _) => LaunchApprovedApp(pinned);
            _pinnedBar.Controls.Add(pBtn);
        }

        var filtered = string.IsNullOrWhiteSpace(filter)
            ? visibleApproved
            : visibleApproved.Where(a =>
                a.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                a.Category.Contains(filter, StringComparison.OrdinalIgnoreCase)).ToList();

        if (filtered.Count == 0)
        {
            _tilesPanel.Controls.Add(new Label
            {
                Text = visibleApproved.Count == 0
                    ? "No applications are currently assigned to this Protected Desktop."
                    : $"No approved applications matched '{filter}'.",
                Font = new Font("Segoe UI", 12, FontStyle.Italic),
                ForeColor = Color.FromArgb(148, 163, 184),
                AutoSize = true,
                Padding = new Padding(12)
            });
        }
        else
        {
            foreach (var app in filtered)
            {
                bool activeSchedule = NexScheduleEvaluator.IsAllowedNow(app, nowLocal);
                var card = new Panel
                {
                    Width = 228,
                    Height = 166,
                    Margin = new Padding(12),
                    BackColor = activeSchedule ? Color.FromArgb(30, 41, 59) : Color.FromArgb(15, 23, 42),
                    Padding = new Padding(16),
                    Cursor = activeSchedule ? Cursors.Hand : Cursors.Default
                };
                card.Paint += (_, e) =>
                {
                    e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                    using var pen = new Pen(activeSchedule ? Color.FromArgb(56, 189, 248) : Color.FromArgb(51, 65, 85), 1);
                    e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1);
                };

                var iconBox = new PictureBox
                {
                    Size = new Size(36, 36),
                    Location = new Point(16, 16),
                    SizeMode = PictureBoxSizeMode.Zoom,
                    BackColor = Color.FromArgb(15, 23, 42)
                };
                var ico = TryLoadAssociatedIcon(app.ExecutablePath);
                if (ico != null) iconBox.Image = ico;

                var catPill = new Label
                {
                    Text = app.ScheduleEnabled ? $"{app.Category} · {app.ScheduleStartHHmm}-{app.ScheduleEndHHmm}" : app.Category.ToUpperInvariant(),
                    Font = new Font("Consolas", 7.5f, FontStyle.Bold),
                    ForeColor = Color.FromArgb(56, 189, 248),
                    Location = new Point(62, 24),
                    Size = new Size(150, 18)
                };

                var nameLbl = new Label
                {
                    Text = app.Name,
                    Font = new Font("Segoe UI", 11f, FontStyle.Bold),
                    ForeColor = Color.FromArgb(248, 250, 252),
                    Location = new Point(16, 62),
                    Size = new Size(196, 44)
                };

                var launchBtn = new Button
                {
                    Text = activeSchedule ? "Launch" : "Outside Schedule",
                    Enabled = activeSchedule && !string.IsNullOrWhiteSpace(app.ExecutablePath),
                    Location = new Point(16, 114),
                    Size = new Size(196, 34),
                    BackColor = activeSchedule ? Color.FromArgb(37, 99, 235) : Color.FromArgb(51, 65, 85),
                    ForeColor = Color.White,
                    FlatStyle = FlatStyle.Flat,
                    Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                    Cursor = Cursors.Hand
                };
                launchBtn.FlatAppearance.BorderSize = 0;
                launchBtn.Click += (_, _) => LaunchApprovedApp(app);

                card.MouseEnter += (_, _) => { if (activeSchedule) card.BackColor = Color.FromArgb(38, 53, 73); };
                card.MouseLeave += (_, _) => { card.BackColor = activeSchedule ? Color.FromArgb(30, 41, 59) : Color.FromArgb(15, 23, 42); };
                card.DoubleClick += (_, _) => { if (activeSchedule) LaunchApprovedApp(app); };

                card.Controls.Add(iconBox);
                card.Controls.Add(catPill);
                card.Controls.Add(nameLbl);
                card.Controls.Add(launchBtn);
                _tilesPanel.Controls.Add(card);
            }
        }

        _tilesPanel.ResumeLayout();
    }

    private static Bitmap? TryLoadAssociatedIcon(string exePath)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return null;
            using var ico = Icon.ExtractAssociatedIcon(exePath);
            return ico?.ToBitmap();
        }
        catch
        {
            return null;
        }
    }

    private void LaunchApprovedApp(NexAppRule app)
    {
        if (!NexScheduleEvaluator.IsAllowedNow(app, DateTimeOffset.Now))
        {
            MessageBox.Show("This application is outside its authorized schedule window.", "Sentinel NEX", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        if (string.IsNullOrWhiteSpace(app.ExecutablePath) || !File.Exists(app.ExecutablePath))
        {
            MessageBox.Show($"Executable not found on disk: {app.ExecutablePath}", "Sentinel NEX", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        try
        {
            _statusToast.Text = $"Launched {app.Name}";
            Process.Start(new ProcessStartInfo(app.ExecutablePath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not start {app.Name}: {ex.Message}", "Sentinel NEX", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void OnEmergencyRecoveryClick(object? sender, EventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_state.RecoveryPinSha256))
        {
            MessageBox.Show(
                "No Local Recovery PIN was configured on this policy. Switch back to UNPROTECTED mode from your Sentinel SOC Device Control page.",
                "Sentinel NEX Recovery",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        using var dlg = new Form
        {
            Text = "Sentinel NEX — Emergency Administrator Recovery",
            Width = 410,
            Height = 205,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            MaximizeBox = false,
            MinimizeBox = false,
            BackColor = Color.FromArgb(15, 23, 42),
            ForeColor = Color.FromArgb(241, 245, 249)
        };
        var lbl = new Label { Text = "Enter Recovery PIN to restore normal Windows desktop:", Left = 20, Top = 20, Width = 360 };
        var box = new TextBox { Left = 20, Top = 52, Width = 355, UseSystemPasswordChar = true };
        var ok = new Button
        {
            Text = "Verify & Restore",
            Left = 20,
            Top = 98,
            Width = 150,
            Height = 36,
            DialogResult = DialogResult.OK,
            BackColor = Color.FromArgb(37, 99, 235),
            ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat
        };
        var cancel = new Button { Text = "Cancel", Left = 185, Top = 98, Width = 100, Height = 36, DialogResult = DialogResult.Cancel };
        dlg.Controls.AddRange(new Control[] { lbl, box, ok, cancel });
        dlg.AcceptButton = ok;

        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var enteredHash = NexPolicyValidator.ComputeSha256Hex(box.Text.Trim());
        if (!string.Equals(enteredHash, _state.RecoveryPinSha256, StringComparison.OrdinalIgnoreCase))
        {
            MessageBox.Show("Invalid Recovery PIN.", "Sentinel NEX", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        var dir = Path.GetDirectoryName(_statePath) ?? Path.GetTempPath();
        var sigPath = Path.Combine(dir, "recovery_requested.json");
        File.WriteAllText(sigPath, JsonSerializer.Serialize(new
        {
            requestedAtUtc = DateTimeOffset.UtcNow,
            policyId = _state.PolicyId
        }));
        _allowClose = true;
        _keyboardGuard.Disable();
        Close();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_allowClose && _state.Mode == "protected")
        {
            e.Cancel = true;
            return;
        }
        _keyboardGuard.Dispose();
        try { _kioskMutex.ReleaseMutex(); } catch { /* ignore */ }
        _kioskMutex.Dispose();
        base.OnFormClosing(e);
    }
}
