using System.Diagnostics;
using System.Text.Json;
using System.Windows.Forms;
using Sentinel.Agent.Core.Nex;

namespace Sentinel.Nex.Workspace;

public sealed class WorkspaceForm : Form
{
    private readonly string _statePath;
    private readonly Label _titleLabel;
    private readonly Label _bannerLabel;
    private readonly Label _metaLabel;
    private readonly Label _clockLabel;
    private readonly FlowLayoutPanel _tilesPanel;
    private readonly Button _recoveryButton;
    private readonly System.Windows.Forms.Timer _refreshTimer;

    private NexWorkspaceStateFile _state = new() { Mode = "protected" };
    private string _lastStateStamp = string.Empty;
    private bool _allowClose;

    public WorkspaceForm(string statePath)
    {
        _statePath = statePath;
        Text = "Sentinel NEX — Protected Workspace";
        FormBorderStyle = FormBorderStyle.None;
        WindowState = FormWindowState.Maximized;
        BackColor = Color.FromArgb(244, 247, 252);
        ForeColor = Color.FromArgb(15, 23, 42);
        StartPosition = FormStartPosition.CenterScreen;

        var header = new Panel
        {
            Dock = DockStyle.Top,
            Height = 84,
            BackColor = Color.White,
            Padding = new Padding(24, 14, 24, 12)
        };

        _titleLabel = new Label
        {
            Text = "SENTINEL NEX — PROTECTED WORKSPACE",
            Font = new Font("Segoe UI", 16, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            AutoSize = true,
            Location = new Point(24, 14)
        };

        _metaLabel = new Label
        {
            Text = "Initializing managed environment...",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular),
            ForeColor = Color.FromArgb(71, 85, 105),
            AutoSize = true,
            Location = new Point(24, 46)
        };

        _clockLabel = new Label
        {
            Text = DateTime.Now.ToString("ddd, MMM dd HH:mm:ss"),
            Font = new Font("Consolas", 11, FontStyle.Bold),
            ForeColor = Color.FromArgb(37, 99, 235),
            AutoSize = true,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(Width - 410, 28)
        };

        _recoveryButton = new Button
        {
            Text = "Local Recovery",
            Width = 150,
            Height = 36,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
            Location = new Point(Width - 180, 22),
            BackColor = Color.FromArgb(241, 245, 249),
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(30, 41, 59)
        };
        _recoveryButton.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
        _recoveryButton.Click += OnEmergencyRecoveryClick;

        header.Controls.Add(_titleLabel);
        header.Controls.Add(_metaLabel);
        header.Controls.Add(_clockLabel);
        header.Controls.Add(_recoveryButton);

        var bannerPanel = new Panel
        {
            Dock = DockStyle.Top,
            Height = 46,
            BackColor = Color.FromArgb(239, 246, 255),
            Padding = new Padding(24, 10, 24, 10)
        };
        _bannerLabel = new Label
        {
            Text = "This Windows workstation is managed by Sentinel NEX. Only approved applications are allowed.",
            Font = new Font("Segoe UI", 10, FontStyle.Bold),
            ForeColor = Color.FromArgb(30, 64, 175),
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft
        };
        bannerPanel.Controls.Add(_bannerLabel);

        _tilesPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            Padding = new Padding(28),
            BackColor = Color.FromArgb(244, 247, 252)
        };

        Controls.Add(_tilesPanel);
        Controls.Add(bannerPanel);
        Controls.Add(header);

        FormClosing += (_, e) =>
        {
            if (!_allowClose && string.Equals(_state.Mode, "protected", StringComparison.OrdinalIgnoreCase))
            {
                e.Cancel = true;
            }
        };

        LoadStateAndRender(force: true);

        _refreshTimer = new System.Windows.Forms.Timer { Interval = 2000 };
        _refreshTimer.Tick += (_, _) =>
        {
            _clockLabel.Text = DateTime.Now.ToString("ddd, MMM dd HH:mm:ss");
            LoadStateAndRender(force: false);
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
                ? "SENTINEL NEX — PROTECTED WORKSPACE"
                : _state.Restrictions.KioskTitle.ToUpperInvariant();
            _bannerLabel.Text = string.IsNullOrWhiteSpace(_state.Restrictions.BannerMessage)
                ? "Managed Sentinel NEX Protected Mode Active."
                : _state.Restrictions.BannerMessage;

            var restrictionTags = new List<string>();
            if (_state.Restrictions.BlockUsbStorage) restrictionTags.Add("USB Storage Blocked");
            if (_state.Restrictions.DisableControlPanel) restrictionTags.Add("Control Panel Off");
            if (_state.Restrictions.DisableTaskManager) restrictionTags.Add("TaskMgr Off");

            _metaLabel.Text = $"Host: {_state.Hostname} · Policy v{_state.PolicyVersion} ({_state.PolicyId}) · Enforcement: {_state.EnforcementMethod}" +
                              (restrictionTags.Count > 0 ? $" · [{string.Join(", ", restrictionTags)}]" : "");
            _recoveryButton.Visible = _state.Restrictions.AllowLocalRecovery;

            RebuildTiles();
        }
        catch
        {
            // Keep existing tiles if file is mid-write
        }
    }

    private void RebuildTiles()
    {
        _tilesPanel.SuspendLayout();
        _tilesPanel.Controls.Clear();

        var nowLocal = DateTimeOffset.Now;
        var visibleApproved = _state.Apps
            .Where(a => a.Visible && a.Allowed && !a.Blocked)
            .OrderBy(a => a.Order)
            .ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (visibleApproved.Count == 0)
        {
            _tilesPanel.Controls.Add(new Label
            {
                Text = "No applications are currently assigned to this Protected Workspace.",
                Font = new Font("Segoe UI", 12, FontStyle.Italic),
                ForeColor = Color.FromArgb(100, 116, 139),
                AutoSize = true,
                Padding = new Padding(12)
            });
        }
        else
        {
            foreach (var app in visibleApproved)
            {
                bool activeSchedule = NexScheduleEvaluator.IsAllowedNow(app, nowLocal);
                var card = new Panel
                {
                    Width = 240,
                    Height = 148,
                    Margin = new Padding(10),
                    BackColor = activeSchedule ? Color.White : Color.FromArgb(241, 245, 249),
                    BorderStyle = BorderStyle.FixedSingle,
                    Padding = new Padding(14)
                };

                var nameLbl = new Label
                {
                    Text = app.Name,
                    Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
                    ForeColor = Color.FromArgb(15, 23, 42),
                    Location = new Point(14, 14),
                    Size = new Size(210, 32)
                };

                var catLbl = new Label
                {
                    Text = app.ScheduleEnabled
                        ? $"{app.Category} · {app.ScheduleStartHHmm}–{app.ScheduleEndHHmm}"
                        : app.Category,
                    Font = new Font("Segoe UI", 8.5f),
                    ForeColor = Color.FromArgb(100, 116, 139),
                    Location = new Point(14, 52),
                    Size = new Size(210, 24)
                };

                var launchBtn = new Button
                {
                    Text = activeSchedule ? "Open Application" : "Scheduled Off",
                    Enabled = activeSchedule && !string.IsNullOrWhiteSpace(app.ExecutablePath),
                    Location = new Point(14, 92),
                    Size = new Size(210, 36),
                    BackColor = activeSchedule ? Color.FromArgb(37, 99, 235) : Color.FromArgb(203, 213, 225),
                    ForeColor = Color.White,
                    FlatStyle = FlatStyle.Flat,
                    Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
                };
                launchBtn.FlatAppearance.BorderSize = 0;
                launchBtn.Click += (_, _) => LaunchApprovedApp(app);

                card.Controls.Add(nameLbl);
                card.Controls.Add(catLbl);
                card.Controls.Add(launchBtn);
                _tilesPanel.Controls.Add(card);
            }
        }

        _tilesPanel.ResumeLayout();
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
                "Local Recovery PIN has not been provisioned for this policy. Switch back to Normal Mode from the Sentinel SOC console.",
                "Sentinel NEX Recovery",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return;
        }

        using var dlg = new Form
        {
            Text = "Sentinel NEX — Local Emergency Recovery",
            Width = 400,
            Height = 200,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            MaximizeBox = false,
            MinimizeBox = false
        };
        var lbl = new Label { Text = "Enter Administrator Recovery PIN to restore Normal Mode:", Left = 20, Top = 20, Width = 340 };
        var box = new TextBox { Left = 20, Top = 50, Width = 340, UseSystemPasswordChar = true };
        var ok = new Button { Text = "Verify & Restore", Left = 20, Top = 95, Width = 140, Height = 34, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", Left = 175, Top = 95, Width = 100, Height = 34, DialogResult = DialogResult.Cancel };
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
        Close();
    }
}
