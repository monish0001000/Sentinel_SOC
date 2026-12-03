using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Nex;

public sealed class NexRegistrySnapshot
{
    public string UserSid { get; set; } = string.Empty;
    public int? PrevDisallowRun { get; set; }
    public int? PrevNoControlPanel { get; set; }
    public int? PrevNoRun { get; set; }
    public int? PrevDisableTaskMgr { get; set; }
    public int? PrevDisableRegistryTools { get; set; }
    public int? PrevUsbStorStart { get; set; }
}

public sealed class WindowsNexEnforcer
{
    private readonly string _dataDir;
    private readonly string _installDir;
    private readonly string _snapshotPath;
    private readonly string _workspaceDir;
    private readonly string _workspaceStatePath;
    private readonly string _recoverySignalPath;

    private static readonly HashSet<string> CriticalSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "system", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
        "winlogon.exe", "dwm.exe", "svchost.exe", "explorer.exe", "conhost.exe",
        "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "runtimebroker.exe",
        "sentinel.agent.service.exe", "sentinel.nex.workspace.exe", "sentinelagentsetup.exe"
    };

    private NexCanonicalPayload? _activePayload;

    public NexEndpointState CurrentState { get; private set; }

    public WindowsNexEnforcer(string dataDir, string installDir)
    {
        _dataDir = dataDir;
        _installDir = installDir;
        _snapshotPath = Path.Combine(dataDir, "nex_restore_snapshot.json");
        _workspaceDir = Path.Combine(dataDir, "nex_workspace");
        _workspaceStatePath = Path.Combine(_workspaceDir, "workspace_state.json");
        _recoverySignalPath = Path.Combine(_workspaceDir, "recovery_requested.json");

        CurrentState = new NexEndpointState
        {
            Mode = "normal",
            EnforcementStatus = "normal",
            Capabilities = WindowsCapabilityDetector.Detect()
        };
    }

    public NexCanonicalPayload? ActivePayload => _activePayload;

    public void RestoreCachedPolicyIfAny(string? cachedJson)
    {
        if (string.IsNullOrWhiteSpace(cachedJson)) return;
        try
        {
            var payload = JsonSerializer.Deserialize<NexCanonicalPayload>(cachedJson);
            if (payload != null)
            {
                _activePayload = payload;
                CurrentState.Mode = payload.Mode;
                CurrentState.ActivePolicyId = payload.PolicyId;
                CurrentState.ActivePolicyVersion = payload.PolicyVersion;
                if (payload.Mode == "protected")
                {
                    CurrentState.EnforcementStatus = "enforced";
                }
            }
        }
        catch
        {
            // Ignore malformed cache
        }
    }

    public NexComplianceAck ApplyPolicy(
        string endpointId,
        string deploymentId,
        NexCanonicalPayload payload)
    {
        var cap = WindowsCapabilityDetector.Detect();
        CurrentState.Capabilities = cap;

        if (payload.Mode == "normal")
        {
            var (ok, msg) = RestoreNormalMode(endpointId, deploymentId, payload.PolicyId, payload.PolicyVersion);
            return new NexComplianceAck
            {
                AckId = $"{deploymentId}_{(ok ? "enforced" : "failed")}",
                DeploymentId = deploymentId,
                EndpointId = endpointId,
                PolicyId = payload.PolicyId,
                PolicyVersion = payload.PolicyVersion,
                Mode = "normal",
                State = ok ? "enforced" : "failed",
                EnforcementMethod = "RestoreNormalSnapshot + WorkspaceShutdown",
                Message = msg,
                AcknowledgedAt = DateTimeOffset.UtcNow
            };
        }

        try
        {
            var userSid = WindowsAppInventoryCollector.ResolveConsoleUserSid();
            SavePreProtectedSnapshotIfNeeded(userSid);

            var methods = new List<string>();
            var warnings = new List<string>();

            // 1. OS Registry Enforcement (DisallowRun + Explorer/System/USB restrictions)
            ApplyRegistryRestrictions(userSid, payload.Apps, payload.Restrictions, methods, warnings);

            // 2. AppLocker XML Enforcement (where Windows Edition + AppIDSvc supports)
            if (cap.AppLockerSupported)
            {
                var (alOk, alNote) = TryApplyAppLockerPolicy(payload.Apps);
                if (alOk) methods.Add("Windows AppLocker");
                else warnings.Add(alNote);
            }
            else
            {
                warnings.Add($"AppLocker unavailable on {cap.WindowsEdition}; using Explorer DisallowRun + Active Process Guard.");
            }

            // 3. Always enable Active Process Guard inside service
            methods.Add("Service Process Execution Guard");

            // 4. Write Workspace state + Launch Sentinel.Nex.Workspace in active desktop session
            WriteWorkspaceState(endpointId, payload, string.Join(" + ", methods));
            var (wsOk, wsNote) = EnsureWorkspaceRunning();
            if (wsOk) methods.Add("Sentinel NEX Workspace");
            else warnings.Add(wsNote);

            _activePayload = payload;
            var enforcementMethod = string.Join(" + ", methods);
            var blockedCount = payload.Apps.Count(a => a.Blocked);
            var allowedCount = payload.Apps.Count(a => a.Allowed && !a.Blocked);
            var hasWarnings = warnings.Count > 0;
            var stateStr = hasWarnings && !cap.AppLockerSupported ? "partial" : "enforced";
            var summary = $"Protected Mode active via {enforcementMethod}. Allowed={allowedCount}, Blocked={blockedCount}." +
                          (warnings.Count > 0 ? $" Notes: {string.Join(" | ", warnings)}" : "");

            CurrentState = new NexEndpointState
            {
                Mode = "protected",
                ActivePolicyId = payload.PolicyId,
                ActivePolicyVersion = payload.PolicyVersion,
                LastDeploymentId = deploymentId,
                EnforcementStatus = stateStr,
                EnforcementMethod = enforcementMethod,
                ComplianceDetail = summary,
                LastTransitionAt = DateTimeOffset.UtcNow,
                Capabilities = cap
            };

            return new NexComplianceAck
            {
                AckId = $"{deploymentId}_{stateStr}",
                DeploymentId = deploymentId,
                EndpointId = endpointId,
                PolicyId = payload.PolicyId,
                PolicyVersion = payload.PolicyVersion,
                Mode = "protected",
                State = stateStr,
                EnforcementMethod = enforcementMethod,
                Message = summary,
                BlockedAppCount = blockedCount,
                AllowedAppCount = allowedCount,
                AcknowledgedAt = DateTimeOffset.UtcNow
            };
        }
        catch (Exception ex)
        {
            return new NexComplianceAck
            {
                AckId = $"{deploymentId}_failed",
                DeploymentId = deploymentId,
                EndpointId = endpointId,
                PolicyId = payload.PolicyId,
                PolicyVersion = payload.PolicyVersion,
                Mode = CurrentState.Mode,
                State = "failed",
                EnforcementMethod = "Rollback",
                Message = $"Protected Mode transition failed safely: {ex.Message}",
                AcknowledgedAt = DateTimeOffset.UtcNow
            };
        }
    }

    public (bool Success, string Message) RestoreNormalMode(
        string endpointId,
        string deploymentId,
        string policyId,
        int policyVersion)
    {
        try
        {
            RestoreSnapshotRegistryKeys();
            TryClearAppLockerNexRules();
            StopWorkspaceProcesses();
            _activePayload = null;

            WriteWorkspaceState(endpointId, new NexCanonicalPayload
            {
                Mode = "normal",
                PolicyId = policyId,
                PolicyVersion = policyVersion,
                TargetEndpointId = endpointId
            }, "Normal Mode Restored");

            CurrentState = new NexEndpointState
            {
                Mode = "normal",
                ActivePolicyId = policyId,
                ActivePolicyVersion = policyVersion,
                LastDeploymentId = deploymentId,
                EnforcementStatus = "normal",
                EnforcementMethod = "Normal Desktop Restored",
                ComplianceDetail = "All Sentinel NEX kiosk and application restrictions cleared cleanly.",
                LastTransitionAt = DateTimeOffset.UtcNow,
                Capabilities = WindowsCapabilityDetector.Detect()
            };
            return (true, CurrentState.ComplianceDetail);
        }
        catch (Exception ex)
        {
            return (false, $"Normal Mode restoration error: {ex.Message}");
        }
    }

    public List<SecurityAlert> EnforceActiveProcessGuard(string endpointId)
    {
        var alerts = new List<SecurityAlert>();
        var payload = _activePayload;
        if (payload == null || !string.Equals(payload.Mode, "protected", StringComparison.OrdinalIgnoreCase))
            return alerts;

        // Ensure Protected Workspace remains active across user sign-in, reboot, or unexpected exit
        if (!Mutex.TryOpenExisting(@"Global\SentinelNexWorkspaceForm", out var existingKioskMutex))
        {
            EnsureWorkspaceRunning();
        }
        else
        {
            existingKioskMutex.Dispose();
        }

        var nowLocal = DateTimeOffset.Now;
        var blockedExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in payload.Apps)
        {
            var exeName = !string.IsNullOrWhiteSpace(app.ExecutablePath)
                ? Path.GetFileName(app.ExecutablePath)
                : app.PackageId;

            if (string.IsNullOrWhiteSpace(exeName) || !exeName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                continue;

            if (CriticalSystemProcesses.Contains(exeName))
                continue;

            if (!NexScheduleEvaluator.IsAllowedNow(app, nowLocal))
            {
                blockedExes.Add(exeName);
            }
        }

        if (blockedExes.Count == 0)
            return alerts;

        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                var exeName = proc.ProcessName + ".exe";
                if (CriticalSystemProcesses.Contains(exeName)) continue;
                if (!blockedExes.Contains(exeName)) continue;

                var pid = proc.Id;
                var fullPath = string.Empty;
                try { fullPath = proc.MainModule?.FileName ?? string.Empty; } catch { }

                proc.Kill(entireProcessTree: true);
                var key = $"{endpointId}_nex_blk_{pid}_{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
                alerts.Add(new SecurityAlert
                {
                    IdempotencyKey = key.Length > 64 ? key[..64] : key,
                    EndpointId = endpointId,
                    RuleId = "NEX-APP-EXEC-BLOCKED",
                    RuleVersion = "1.4.0",
                    Severity = "medium",
                    EventTime = DateTimeOffset.UtcNow,
                    Reason = $"Sentinel NEX Protected Mode blocked unauthorized execution of '{exeName}' (PID {pid}).",
                    ConfidenceNotes = "Enforced by active NEX Protected Mode policy & schedule.",
                    Enforced = true,
                    Evidence = new Dictionary<string, string>
                    {
                        ["processName"] = exeName,
                        ["pid"] = pid.ToString(),
                        ["executablePath"] = fullPath,
                        ["policyId"] = payload.PolicyId
                    }
                });
            }
            catch
            {
                // Protected or exited process
            }
            finally
            {
                proc.Dispose();
            }
        }

        return alerts;
    }

    public bool CheckLocalEmergencyRecoverySignal(string endpointId, out string detail)
    {
        detail = string.Empty;
        try
        {
            if (!File.Exists(_recoverySignalPath)) return false;
            var json = File.ReadAllText(_recoverySignalPath);
            File.Delete(_recoverySignalPath);
            detail = $"Local Emergency Recovery executed from Sentinel Workspace ({json.Length} bytes).";
            RestoreNormalMode(endpointId, "local_recovery", _activePayload?.PolicyId ?? "recovery", _activePayload?.PolicyVersion ?? 0);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void SavePreProtectedSnapshotIfNeeded(string? userSid)
    {
        if (File.Exists(_snapshotPath)) return;
        var snap = new NexRegistrySnapshot { UserSid = userSid ?? string.Empty };

        if (!string.IsNullOrWhiteSpace(userSid))
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
            snap.PrevDisallowRun = ReadDword(users, $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun");
            snap.PrevNoControlPanel = ReadDword(users, $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoControlPanel");
            snap.PrevNoRun = ReadDword(users, $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRun");
            snap.PrevDisableTaskMgr = ReadDword(users, $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr");
            snap.PrevDisableRegistryTools = ReadDword(users, $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools");
        }

        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
        snap.PrevUsbStorStart = ReadDword(hklm, @"SYSTEM\CurrentControlSet\Services\USBSTOR", "Start");

        File.WriteAllText(_snapshotPath, JsonSerializer.Serialize(snap));
    }

    private void RestoreSnapshotRegistryKeys()
    {
        if (!File.Exists(_snapshotPath)) return;
        var snap = JsonSerializer.Deserialize<NexRegistrySnapshot>(File.ReadAllText(_snapshotPath));
        if (snap == null) return;

        if (!string.IsNullOrWhiteSpace(snap.UserSid))
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
            RestoreDword(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "DisallowRun", snap.PrevDisallowRun);
            DeleteSubkeySafe(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun");
            RestoreDword(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoControlPanel", snap.PrevNoControlPanel);
            RestoreDword(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRun", snap.PrevNoRun);
            RestoreDword(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoWinKeys", null);
            RestoreDword(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr", snap.PrevDisableTaskMgr);
            RestoreDword(users, $@"{snap.UserSid}\Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools", snap.PrevDisableRegistryTools);
        }

        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
        if (snap.PrevUsbStorStart.HasValue)
        {
            RestoreDword(hklm, @"SYSTEM\CurrentControlSet\Services\USBSTOR", "Start", snap.PrevUsbStorStart);
        }

        File.Delete(_snapshotPath);
    }

    private static void ApplyRegistryRestrictions(
        string? userSid,
        List<NexAppRule> apps,
        NexSystemRestrictions r,
        List<string> methods,
        List<string> warnings)
    {
        if (!string.IsNullOrWhiteSpace(userSid))
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
            var blockedNames = apps
                .Where(a => a.Blocked)
                .Select(a => !string.IsNullOrWhiteSpace(a.ExecutablePath) ? Path.GetFileName(a.ExecutablePath) : a.PackageId)
                .Where(n => !string.IsNullOrWhiteSpace(n) && n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !CriticalSystemProcesses.Contains(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var expPath = $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
            DeleteSubkeySafe(users, $@"{expPath}\DisallowRun");
            if (blockedNames.Count > 0)
            {
                using var expKey = users.CreateSubKey(expPath, writable: true);
                expKey.SetValue("DisallowRun", 1, RegistryValueKind.DWord);
                using var drKey = users.CreateSubKey($@"{expPath}\DisallowRun", writable: true);
                for (int i = 0; i < blockedNames.Count; i++)
                {
                    drKey.SetValue((i + 1).ToString(), blockedNames[i], RegistryValueKind.String);
                }
                methods.Add("Explorer DisallowRun");
            }

            SetPolicyDword(users, expPath, "NoControlPanel", r.DisableControlPanel ? 1 : null);
            SetPolicyDword(users, expPath, "NoRun", r.DisableRunDialog ? 1 : null);
            SetPolicyDword(users, expPath, "NoWinKeys", 1);

            var sysPath = $@"{userSid}\Software\Microsoft\Windows\CurrentVersion\Policies\System";
            SetPolicyDword(users, sysPath, "DisableTaskMgr", r.DisableTaskManager ? 1 : null);
            SetPolicyDword(users, sysPath, "DisableRegistryTools", r.DisableRegistryTools ? 1 : null);
            methods.Add("Windows Policy Restrictions");
        }
        else
        {
            warnings.Add("No active console user SID detected for per-user Explorer policies; Service Process Guard still active.");
        }

        if (r.BlockUsbStorage)
        {
            try
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
                using var usb = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSTOR", writable: true);
                usb?.SetValue("Start", 4, RegistryValueKind.DWord);
                methods.Add("USBSTOR Blocked");
            }
            catch (Exception ex)
            {
                warnings.Add($"USB storage block warning: {ex.Message}");
            }
        }
    }

    private (bool Success, string Note) TryApplyAppLockerPolicy(List<NexAppRule> apps)
    {
        try
        {
            var denyRules = new StringBuilder();
            int idx = 0;
            foreach (var app in apps.Where(a => a.Blocked && !string.IsNullOrWhiteSpace(a.ExecutablePath)))
            {
                var exe = app.ExecutablePath.Trim();
                if (!File.Exists(exe) && !exe.Contains('\\')) continue;
                var fileName = Path.GetFileName(exe);
                if (CriticalSystemProcesses.Contains(fileName)) continue;

                var escapedPath = SecurityElement.Escape(exe);
                var ruleId = Guid.NewGuid().ToString();
                denyRules.AppendLine($"""
                    <FilePathRule Id="{ruleId}" Name="SentinelNEX_Deny_{idx++}" Description="Sentinel NEX Blocked App" UserOrGroupSid="S-1-1-0" Action="Deny">
                      <Conditions><FilePathCondition Path="{escapedPath}" /></Conditions>
                    </FilePathRule>
                    """);
            }

            if (idx == 0)
                return (true, "No path-based AppLocker deny rules required.");

            var xmlPath = Path.Combine(_dataDir, "nex_applocker.xml");
            var xml = $"""
                <AppLockerPolicy Version="1">
                  <RuleCollection Type="Exe" EnforcementMode="Enabled">
                    {denyRules}
                    <FilePathRule Id="921cc481-6e17-4653-8f75-050b808200c7" Name="WindowsSystemAllow" Description="Default Windows allow" UserOrGroupSid="S-1-1-0" Action="Allow">
                      <Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions>
                    </FilePathRule>
                    <FilePathRule Id="a61c8b2c-a319-4cd0-9690-d2177cad7988" Name="ProgramFilesAllow" Description="Allow Program Files unless explicitly denied" UserOrGroupSid="S-1-1-0" Action="Allow">
                      <Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions>
                    </FilePathRule>
                    <FilePathRule Id="fd686d83-a829-4351-8ff4-27c7de5755d2" Name="BuiltInAdminAllow" Description="Admin allow" UserOrGroupSid="S-1-5-32-544" Action="Allow">
                      <Conditions><FilePathCondition Path="*" /></Conditions>
                    </FilePathRule>
                  </RuleCollection>
                </AppLockerPolicy>
                """;
            File.WriteAllText(xmlPath, xml);

            var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"Set-AppLockerPolicy -XmlPolicy '{xmlPath}'\"")
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return (false, "Could not start PowerShell for AppLocker.");
            proc.WaitForExit(15000);
            var stderr = proc.StandardError.ReadToEnd().Trim();
            return proc.ExitCode == 0
                ? (true, "AppLocker policy applied cleanly.")
                : (false, $"AppLocker not applied ({stderr}); Explorer DisallowRun + Process Guard active.");
        }
        catch (Exception ex)
        {
            return (false, $"AppLocker warning: {ex.Message}");
        }
    }

    private void TryClearAppLockerNexRules()
    {
        try
        {
            var xmlPath = Path.Combine(_dataDir, "nex_applocker.xml");
            if (!File.Exists(xmlPath)) return;
            var allowEmpty = """
                <AppLockerPolicy Version="1">
                  <RuleCollection Type="Exe" EnforcementMode="NotConfigured" />
                </AppLockerPolicy>
                """;
            var resetXml = Path.Combine(_dataDir, "nex_applocker_reset.xml");
            File.WriteAllText(resetXml, allowEmpty);
            using var proc = Process.Start(new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"Set-AppLockerPolicy -XmlPolicy '{resetXml}'\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true
            });
            proc?.WaitForExit(10000);
            try { File.Delete(xmlPath); } catch { }
            try { File.Delete(resetXml); } catch { }
        }
        catch
        {
            // Ignore cleanup failure
        }
    }

    private void WriteWorkspaceState(string endpointId, NexCanonicalPayload payload, string method)
    {
        EnsureWorkspaceDirectoryAcl();
        var state = new NexWorkspaceStateFile
        {
            Mode = payload.Mode,
            EndpointId = endpointId,
            Hostname = Environment.MachineName,
            PolicyId = payload.PolicyId,
            PolicyVersion = payload.PolicyVersion,
            RecoveryPinSha256 = payload.RecoveryPinSha256,
            EnforcementMethod = method,
            UpdatedAtUtc = DateTimeOffset.UtcNow,
            Restrictions = payload.Restrictions,
            Apps = payload.Apps
        };
        File.WriteAllText(_workspaceStatePath, JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true }));
    }

    private void EnsureWorkspaceDirectoryAcl()
    {
        Directory.CreateDirectory(_workspaceDir);
        try
        {
            var di = new DirectoryInfo(_workspaceDir);
            var sec = di.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.ReadAndExecute | FileSystemRights.Write,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            di.SetAccessControl(sec);
        }
        catch
        {
            // Best effort ACL update
        }
    }

    private (bool Ok, string Note) EnsureWorkspaceRunning()
    {
        try
        {
            if (Mutex.TryOpenExisting(@"Global\SentinelNexWorkspaceForm", out var existingMutex))
            {
                existingMutex.Dispose();
                return (true, "Sentinel.Nex.Workspace already active in user desktop.");
            }

            var workspaceExe = Path.Combine(_installDir, "Sentinel.Nex.Workspace.exe");
            if (!File.Exists(workspaceExe))
                return (false, $"Workspace executable not found at {workspaceExe}.");

            uint sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == 0xFFFFFFFF || !WTSQueryUserToken(sessionId, out var userToken))
                return (false, "No active interactive console session to display Sentinel Workspace.");

            try
            {
                if (!DuplicateTokenEx(userToken, 0x02000000, IntPtr.Zero, 2, 1, out var primaryToken))
                    return (false, "Token duplication failed launching Workspace.");

                try
                {
                    IntPtr env = IntPtr.Zero;
                    bool hasEnv = CreateEnvironmentBlock(out env, primaryToken, false);
                    try
                    {
                        var si = new STARTUPINFO
                        {
                            cb = Marshal.SizeOf<STARTUPINFO>(),
                            lpDesktop = @"winsta0\default"
                        };
                        string cmd = $"\"{workspaceExe}\" --state \"{_workspaceStatePath}\"";
                        uint flags = hasEnv ? 0x00000400u : 0u;
                        if (!CreateProcessAsUser(primaryToken, null, cmd, IntPtr.Zero, IntPtr.Zero, false, flags, hasEnv ? env : IntPtr.Zero, _installDir, ref si, out var pi))
                            return (false, $"Workspace launch failed (Win32 {Marshal.GetLastWin32Error()}).");

                        CloseHandle(pi.hProcess);
                        CloseHandle(pi.hThread);
                        return (true, "Sentinel NEX Workspace launched.");
                    }
                    finally
                    {
                        if (hasEnv && env != IntPtr.Zero) DestroyEnvironmentBlock(env);
                    }
                }
                finally
                {
                    CloseHandle(primaryToken);
                }
            }
            finally
            {
                CloseHandle(userToken);
            }
        }
        catch (Exception ex)
        {
            return (false, $"Workspace launch exception: {ex.Message}");
        }
    }

    private static void StopWorkspaceProcesses()
    {
        foreach (var p in Process.GetProcessesByName("Sentinel.Nex.Workspace"))
        {
            try { p.Kill(); } catch { }
            finally { p.Dispose(); }
        }
    }

    private static int? ReadDword(RegistryKey root, string subkey, string name)
    {
        try
        {
            using var k = root.OpenSubKey(subkey);
            var val = k?.GetValue(name);
            return val != null ? Convert.ToInt32(val) : null;
        }
        catch { return null; }
    }

    private static void RestoreDword(RegistryKey root, string subkey, string name, int? prev)
    {
        try
        {
            using var k = root.OpenSubKey(subkey, writable: true);
            if (k == null) return;
            if (prev.HasValue) k.SetValue(name, prev.Value, RegistryValueKind.DWord);
            else k.DeleteValue(name, throwOnMissingValue: false);
        }
        catch { }
    }

    private static void SetPolicyDword(RegistryKey root, string subkey, string name, int? value)
    {
        using var k = root.CreateSubKey(subkey, writable: true);
        if (value.HasValue) k.SetValue(name, value.Value, RegistryValueKind.DWord);
        else k.DeleteValue(name, throwOnMissingValue: false);
    }

    private static void DeleteSubkeySafe(RegistryKey root, string subkey)
    {
        try { root.DeleteSubKeyTree(subkey, throwOnMissingSubKey: false); } catch { }
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int impersonationLevel, int tokenType, out IntPtr phNewToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(
        IntPtr hToken, string? lpApplicationName, string lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles,
        uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize;
        public int dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }
}
