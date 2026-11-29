using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace Sentinel.Agent.Core.Security;

/// <summary>
/// Locks the active interactive Windows desktop session from a Session 0 service safely.
/// </summary>
public static class LockWorkstationHelper
{
    private const uint WTS_CURRENT_SERVER_HANDLE = 0;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;
    private const uint MAXIMUM_ALLOWED = 0x02000000;
    private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    private const uint CREATE_NO_WINDOW = 0x08000000;

    public static (bool Success, string Message) TryLockActiveSession() =>
        TryLockActiveSession(null, null);

    public static (bool Success, string Message) TryLockActiveSession(
        UnlockWatchJob? watchJob,
        string? jobsDirectory)
    {
        if (!OperatingSystem.IsWindows())
            return (false, "Screen lock is only supported on Windows.");

        try
        {
            uint sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == 0xFFFFFFFF)
                return (false, "No active interactive Windows console session found.");

            if (!WTSQueryUserToken(sessionId, out IntPtr userToken))
            {
                int err = Marshal.GetLastWin32Error();
                return (false, $"Could not query user token for console session {sessionId} (Win32 {err}).");
            }

            try
            {
                if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, IntPtr.Zero, SecurityImpersonation, TokenPrimary, out IntPtr primaryToken))
                {
                    return (false, $"DuplicateTokenEx failed (Win32 {Marshal.GetLastWin32Error()}).");
                }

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

                        string cmd = $"\"{Path.Combine(Environment.SystemDirectory, "rundll32.exe")}\" user32.dll,LockWorkStation";
                        uint flags = CREATE_NO_WINDOW | (hasEnv ? CREATE_UNICODE_ENVIRONMENT : 0);

                        if (!CreateProcessAsUser(
                            primaryToken,
                            null,
                            cmd,
                            IntPtr.Zero,
                            IntPtr.Zero,
                            false,
                            flags,
                            hasEnv ? env : IntPtr.Zero,
                            Environment.SystemDirectory,
                            ref si,
                            out var pi))
                        {
                            return (false, $"CreateProcessAsUser failed (Win32 {Marshal.GetLastWin32Error()}).");
                        }

                        CloseHandle(pi.hProcess);
                        CloseHandle(pi.hThread);

                        string watchNote = string.Empty;
                        if (watchJob != null && !string.IsNullOrWhiteSpace(jobsDirectory))
                        {
                            watchNote = " " + LaunchUnlockWatchHelper(primaryToken, env, hasEnv, flags, watchJob, jobsDirectory);
                        }

                        return (true, $"Locked interactive Windows console session {sessionId}.{watchNote}");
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
            return (false, $"Screen lock exception: {ex.Message}");
        }
    }

    private static string LaunchUnlockWatchHelper(
        IntPtr primaryToken,
        IntPtr env,
        bool hasEnv,
        uint flags,
        UnlockWatchJob watchJob,
        string jobsDirectory)
    {
        try
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
                return "Unlock camera watch skipped (executable path unavailable).";

            using var id = new WindowsIdentity(primaryToken);
            SecurityIdentifier? userSid = id.User;

            EnsureInteractiveDirectoryAcl(jobsDirectory, userSid);
            if (!string.IsNullOrWhiteSpace(watchJob.ResultsDirectory))
                EnsureInteractiveDirectoryAcl(watchJob.ResultsDirectory, userSid);

            var jobFile = Path.Combine(jobsDirectory, $"{watchJob.JobId}.json");
            File.WriteAllText(jobFile, JsonSerializer.Serialize(watchJob));

            if (userSid != null)
            {
                var fi = new FileInfo(jobFile);
                var fSec = fi.GetAccessControl();
                fSec.AddAccessRule(new FileSystemAccessRule(userSid, FileSystemRights.Modify | FileSystemRights.Delete, AccessControlType.Allow));
                fi.SetAccessControl(fSec);
            }

            var si = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = @"winsta0\default"
            };
            string cmd = $"\"{exePath}\" --unlock-watch --job \"{jobFile}\"";
            if (!CreateProcessAsUser(
                primaryToken,
                null,
                cmd,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                flags,
                hasEnv ? env : IntPtr.Zero,
                Path.GetDirectoryName(exePath) ?? Environment.SystemDirectory,
                ref si,
                out var pi))
            {
                return $"Unlock camera watch launch warning (Win32 {Marshal.GetLastWin32Error()}).";
            }

            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            return $"Armed unlock camera watcher ({watchJob.PhotoCount} photos → Telegram).";
        }
        catch (Exception ex)
        {
            return $"Unlock camera watch warning: {ex.Message}";
        }
    }

    public static (bool Success, int ProcessId, string Message) StartInteractiveProcess(
        string executablePath,
        string arguments,
        string? interactiveDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
            return (false, 0, $"Interactive executable not found: {executablePath}");

        IntPtr userToken = IntPtr.Zero;
        IntPtr primaryToken = IntPtr.Zero;
        IntPtr env = IntPtr.Zero;
        bool hasEnv = false;

        try
        {
            uint sessionId = WTSGetActiveConsoleSessionId();
            if (sessionId == 0xFFFFFFFF)
                return (false, 0, "No active interactive console session.");

            if (!WTSQueryUserToken(sessionId, out userToken))
                return (false, 0, $"WTSQueryUserToken failed (Win32 {Marshal.GetLastWin32Error()}).");

            if (!DuplicateTokenEx(userToken, 0x02000000, IntPtr.Zero, 2, 1, out primaryToken))
                return (false, 0, $"DuplicateTokenEx failed (Win32 {Marshal.GetLastWin32Error()}).");

            if (!string.IsNullOrWhiteSpace(interactiveDirectory))
            {
                using var id = new WindowsIdentity(primaryToken);
                EnsureInteractiveDirectoryAcl(interactiveDirectory, id.User);
            }

            hasEnv = CreateEnvironmentBlock(out env, primaryToken, false);
            uint flags = 0x08000000 | (hasEnv ? 0x00000400u : 0u); // CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT

            var si = new STARTUPINFO
            {
                cb = Marshal.SizeOf<STARTUPINFO>(),
                lpDesktop = @"winsta0\default"
            };
            var cmd = string.IsNullOrWhiteSpace(arguments)
                ? $"\"{executablePath}\""
                : $"\"{executablePath}\" {arguments}";

            if (!CreateProcessAsUser(
                primaryToken,
                null,
                cmd,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                flags,
                hasEnv ? env : IntPtr.Zero,
                Path.GetDirectoryName(executablePath) ?? Environment.SystemDirectory,
                ref si,
                out var pi))
            {
                return (false, 0, $"CreateProcessAsUser failed (Win32 {Marshal.GetLastWin32Error()}).");
            }

            int pid = pi.dwProcessId;
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            return (true, pid, $"Started interactive worker PID {pid} in session {sessionId}.");
        }
        catch (Exception ex)
        {
            return (false, 0, $"StartInteractiveProcess failed: {ex.Message}");
        }
        finally
        {
            if (hasEnv && env != IntPtr.Zero) DestroyEnvironmentBlock(env);
            if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
            if (userToken != IntPtr.Zero) CloseHandle(userToken);
        }
    }

    private static void EnsureInteractiveDirectoryAcl(string path, SecurityIdentifier? userSid)
    {
        Directory.CreateDirectory(path);
        if (userSid == null) return;
        var di = new DirectoryInfo(path);
        var sec = di.GetAccessControl();
        sec.AddAccessRule(new FileSystemAccessRule(
            userSid,
            FileSystemRights.Modify | FileSystemRights.DeleteSubdirectoriesAndFiles,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        di.SetAccessControl(sec);
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(
        IntPtr hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out IntPtr phNewToken);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(
        IntPtr hToken,
        string? lpApplicationName,
        string lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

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
