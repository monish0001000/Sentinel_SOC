using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Sentinel.Agent.Core.Detection;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Collectors;

/// <summary>
/// Collects real Windows processes and parent-child PID hierarchy via Toolhelp32 + Win32 native queries.
/// </summary>
public static class ProcessTreeCollector
{
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int ProcessCommandLineInformation = 60;

    public static List<ProcessNodeSummary> CollectProcessTree(
        IEnumerable<string> suspiciousTempDirs,
        int maxNodes = 60)
    {
        var rawMap = new Dictionary<int, ProcessNodeSummary>();
        var snapshotHandle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshotHandle == IntPtr.Zero || snapshotHandle == new IntPtr(-1))
            return new();

        try
        {
            var entry = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32>() };
            if (Process32FirstW(snapshotHandle, ref entry))
            {
                do
                {
                    int pid = (int)entry.th32ProcessID;
                    if (pid == 0) continue;

                    var exePath = QueryProcessPath(pid);
                    var cmdLine = DetectionEngine.SanitizeCommandLine(QueryProcessCommandLine(pid));
                    long memMb = 0;
                    int sessionId = 0;
                    try
                    {
                        using var p = Process.GetProcessById(pid);
                        memMb = p.WorkingSet64 / (1024 * 1024);
                        sessionId = p.SessionId;
                    }
                    catch
                    {
                        // Protected process metadata inaccessible
                    }

                    rawMap[pid] = new ProcessNodeSummary
                    {
                        Pid = pid,
                        ParentPid = (int)entry.th32ParentProcessID,
                        Name = entry.szExeFile ?? "unknown",
                        ExecutablePath = exePath,
                        CommandLine = cmdLine,
                        SessionId = sessionId,
                        MemoryMb = memMb
                    };
                }
                while (Process32NextW(snapshotHandle, ref entry));
            }
        }
        finally
        {
            CloseHandle(snapshotHandle);
        }

        // Resolve ParentName & evaluate risk rules across every real running process
        var flaggedPids = new HashSet<int>();
        foreach (var node in rawMap.Values)
        {
            if (rawMap.TryGetValue(node.ParentPid, out var parent))
            {
                node.ParentName = parent.Name;
            }
            var (risk, reason, _, _) = DetectionEngine.EvaluateProcess(node, suspiciousTempDirs);
            node.RiskLevel = risk;
            node.RiskReason = reason;
            if (risk != "clean")
            {
                flaggedPids.Add(node.Pid);
                // Keep parent chain intact for flagged nodes
                int cur = node.ParentPid;
                int guard = 0;
                while (cur > 0 && guard++ < 8 && rawMap.TryGetValue(cur, out var anc))
                {
                    flaggedPids.Add(anc.Pid);
                    cur = anc.ParentPid;
                }
            }
        }

        // Select all flagged nodes + their ancestor chains first, then top active processes by RAM
        var selected = new List<ProcessNodeSummary>();
        var added = new HashSet<int>();

        foreach (var pid in flaggedPids)
        {
            if (rawMap.TryGetValue(pid, out var n) && added.Add(n.Pid))
                selected.Add(n);
        }

        foreach (var n in rawMap.Values
            .OrderByDescending(p => p.SessionId > 0)
            .ThenByDescending(p => p.MemoryMb))
        {
            if (selected.Count >= maxNodes) break;
            if (added.Add(n.Pid))
            {
                selected.Add(n);
                // Ensure immediate parent exists in the list too
                if (rawMap.TryGetValue(n.ParentPid, out var par) && selected.Count < maxNodes && added.Add(par.Pid))
                    selected.Add(par);
            }
        }

        return selected;
    }

    private static string QueryProcessPath(int pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (hProc == IntPtr.Zero) return string.Empty;
        try
        {
            var sb = new StringBuilder(512);
            uint size = (uint)sb.Capacity;
            return QueryFullProcessImageNameW(hProc, 0, sb, ref size) ? sb.ToString() : string.Empty;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    private static string QueryProcessCommandLine(int pid)
    {
        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (hProc == IntPtr.Zero) return string.Empty;
        try
        {
            uint needed = 0;
            _ = NtQueryInformationProcess(hProc, ProcessCommandLineInformation, IntPtr.Zero, 0, out needed);
            if (needed is 0 or > 32768)
                needed = 2048;

            IntPtr buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                int status = NtQueryInformationProcess(hProc, ProcessCommandLineInformation, buffer, needed, out _);
                if (status != 0) return string.Empty;
                var ustr = Marshal.PtrToStructure<UNICODE_STRING>(buffer);
                if (ustr.Buffer == IntPtr.Zero || ustr.Length == 0) return string.Empty;
                return Marshal.PtrToStringUni(ustr.Buffer, ustr.Length / 2) ?? string.Empty;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        catch
        {
            return string.Empty;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32 lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        IntPtr processInformation,
        uint processInformationLength,
        out uint returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }
}
