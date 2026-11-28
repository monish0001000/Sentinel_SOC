using System.Runtime.InteropServices;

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

    public static (bool Success, string Message) TryLockActiveSession()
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
                        return (true, $"Locked interactive Windows console session {sessionId}.");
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
