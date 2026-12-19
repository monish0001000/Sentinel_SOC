using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Collectors;

public sealed class SystemTelemetryCollector
{
    private readonly ILogger<SystemTelemetryCollector>? _logger;
    private ulong _prevIdleTime;
    private ulong _prevKernelTime;
    private ulong _prevUserTime;
    private bool _hasPrevCpu;

    private long _prevNetBytesSent;
    private long _prevNetBytesReceived;
    private DateTimeOffset _prevNetTimestamp;
    private bool _hasPrevNet;

    private readonly string _agentVersion;
    private readonly string _agentIntegrityHash;

    public SystemTelemetryCollector(ILogger<SystemTelemetryCollector>? logger = null)
    {
        _logger = logger;
        _agentVersion = Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "1.0.0";
        _agentIntegrityHash = ComputeSelfSha256();
        TrySampleCpuTimes(out _prevIdleTime, out _prevKernelTime, out _prevUserTime, out _hasPrevCpu);
    }

    public SystemTelemetrySnapshot Collect(
        string endpointId,
        bool includeConnections = true,
        IEnumerable<string>? suspiciousTempDirs = null)
    {
        var now = DateTimeOffset.UtcNow;
        var (memPct, memUsedMb, memAvailMb, memTotalMb) = CollectMemory();
        var (diskPct, diskFreeGb, diskTotalGb) = CollectSystemDisk();
        var (osVersion, osBuild) = CollectWindowsVersion();
        var (txPerSec, rxPerSec, interfaces) = CollectNetwork(now);
        var (batteryPct, isCharging, powerSource) = CollectPowerStatus();
        var (camActive, camApp) = CollectCapabilityUsage("webcam");
        var (micActive, micApp) = CollectCapabilityUsage("microphone");
        var locationStatus = CollectLocationStatus();
        var fwProfiles = CollectFirewallProfilesSummary();
        var tempDirs = suspiciousTempDirs ?? new[] { @"%TEMP%", @"C:\Windows\Temp", @"C:\Users\Public" }
            .Select(Environment.ExpandEnvironmentVariables);

        return new SystemTelemetrySnapshot
        {
            IdempotencyKey = $"{endpointId}_{now:yyyyMMddHHmmss}_{Guid.NewGuid():N}"[..48],
            EndpointId = endpointId,
            CapturedAt = now,
            Hostname = Environment.MachineName,
            OsVersion = osVersion,
            OsBuild = osBuild,
            AgentVersion = _agentVersion,
            AgentIntegrityHash = _agentIntegrityHash,
            CpuPercent = Math.Round(CollectCpuPercent(), 2),
            MemoryPercent = Math.Round(memPct, 2),
            MemoryUsedMb = memUsedMb,
            MemoryAvailableMb = memAvailMb,
            MemoryTotalMb = memTotalMb,
            DiskPercent = Math.Round(diskPct, 2),
            DiskFreeGb = diskFreeGb,
            DiskTotalGb = diskTotalGb,
            UptimeSeconds = Environment.TickCount64 / 1000,
            ProcessCount = Process.GetProcesses().Length,
            FirewallEnabled = IsWindowsFirewallEnabled(),
            BatteryPercent = batteryPct,
            IsCharging = isCharging,
            PowerSource = powerSource,
            CameraInUse = camActive,
            CameraApp = camApp,
            MicrophoneInUse = micActive,
            MicrophoneApp = micApp,
            LocationStatus = locationStatus,
            FirewallProfilesSummary = fwProfiles,
            NetworkBytesSentPerSec = txPerSec,
            NetworkBytesReceivedPerSec = rxPerSec,
            NetworkInterfaces = interfaces,
            ActiveConnections = includeConnections ? CollectActiveConnections(maxEntries: 25) : new(),
            ProcessTree = includeConnections ? ProcessTreeCollector.CollectProcessTree(tempDirs, maxNodes: 60) : new()
        };
    }

    private double CollectCpuPercent()
    {
        if (!TrySampleCpuTimes(out var idle, out var kernel, out var user, out var ok) || !ok)
            return 0.0;

        if (!_hasPrevCpu)
        {
            _prevIdleTime = idle;
            _prevKernelTime = kernel;
            _prevUserTime = user;
            _hasPrevCpu = true;
            return 0.0;
        }

        var idleDelta = idle - _prevIdleTime;
        var kernelDelta = kernel - _prevKernelTime;
        var userDelta = user - _prevUserTime;

        _prevIdleTime = idle;
        _prevKernelTime = kernel;
        _prevUserTime = user;

        var total = kernelDelta + userDelta;
        if (total == 0) return 0.0;

        var busy = total - idleDelta;
        return Math.Clamp((double)busy / total * 100.0, 0.0, 100.0);
    }

    private static (double Percent, long UsedMb, long AvailMb, long TotalMb) CollectMemory()
    {
        var memStatus = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        if (!GlobalMemoryStatusEx(ref memStatus))
            return (0, 0, 0, 0);

        var totalMb = (long)(memStatus.ullTotalPhys / (1024 * 1024));
        var availMb = (long)(memStatus.ullAvailPhys / (1024 * 1024));
        var usedMb = Math.Max(0, totalMb - availMb);
        var pct = totalMb > 0 ? (double)usedMb / totalMb * 100.0 : 0.0;
        return (pct, usedMb, availMb, totalMb);
    }

    private static (double Percent, long FreeGb, long TotalGb) CollectSystemDisk()
    {
        try
        {
            var sysRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
            var drive = new DriveInfo(sysRoot);
            if (!drive.IsReady || drive.TotalSize <= 0)
                return (0, 0, 0);

            var totalGb = drive.TotalSize / (1024L * 1024 * 1024);
            var freeGb = drive.AvailableFreeSpace / (1024L * 1024 * 1024);
            var used = drive.TotalSize - drive.AvailableFreeSpace;
            var pct = (double)used / drive.TotalSize * 100.0;
            return (pct, freeGb, totalGb);
        }
        catch
        {
            return (0, 0, 0);
        }
    }

    private static (string OsVersion, string OsBuild) CollectWindowsVersion()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key is not null)
            {
                var productName = key.GetValue("ProductName")?.ToString() ?? "Windows";
                var displayVersion = key.GetValue("DisplayVersion")?.ToString() ?? "";
                var build = key.GetValue("CurrentBuildNumber")?.ToString() ?? Environment.OSVersion.Version.Build.ToString();
                var ubr = key.GetValue("UBR")?.ToString() ?? "0";

                if (int.TryParse(build, out var buildNum) && buildNum >= 22000 && productName.Contains("Windows 10"))
                    productName = productName.Replace("Windows 10", "Windows 11");

                var versionStr = string.IsNullOrWhiteSpace(displayVersion) ? productName : $"{productName} ({displayVersion})";
                return (versionStr, $"{build}.{ubr}");
            }
        }
        catch
        {
            // Fallback to Environment.OSVersion
        }
        return (Environment.OSVersion.VersionString, Environment.OSVersion.Version.Build.ToString());
    }

    private (long TxPerSec, long RxPerSec, List<NetworkInterfaceSummary> Interfaces) CollectNetwork(DateTimeOffset now)
    {
        var summaries = new List<NetworkInterfaceSummary>();
        long totalSent = 0;
        long totalRecv = 0;

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                if (nic.OperationalStatus == OperationalStatus.Up)
                {
                    var stats = nic.GetIPStatistics();
                    totalSent += stats.BytesSent;
                    totalRecv += stats.BytesReceived;
                }

                summaries.Add(new NetworkInterfaceSummary
                {
                    Name = nic.Name,
                    Status = nic.OperationalStatus.ToString(),
                    Type = nic.NetworkInterfaceType.ToString(),
                    SpeedMbps = nic.Speed > 0 ? nic.Speed / 1_000_000 : 0
                });
            }
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Error enumerating network interfaces");
        }

        long txRate = 0;
        long rxRate = 0;
        if (_hasPrevNet)
        {
            var elapsed = (now - _prevNetTimestamp).TotalSeconds;
            if (elapsed > 0.5)
            {
                txRate = Math.Max(0, (long)((totalSent - _prevNetBytesSent) / elapsed));
                rxRate = Math.Max(0, (long)((totalRecv - _prevNetBytesReceived) / elapsed));
            }
        }

        _prevNetBytesSent = totalSent;
        _prevNetBytesReceived = totalRecv;
        _prevNetTimestamp = now;
        _hasPrevNet = true;

        return (txRate, rxRate, summaries.Take(10).ToList());
    }

    private static readonly ConcurrentDictionary<string, string> ReverseDnsCache = new();

    private static List<NetworkConnectionSummary> CollectActiveConnections(int maxEntries)
    {
        var results = new List<NetworkConnectionSummary>();
        var pidNames = new Dictionary<int, string>();

        try
        {
            var tcpRows = GetTcpTableWithOwningPid();
            var ordered = tcpRows
                .OrderByDescending(r => r.State == "Established")
                .ThenBy(r => IsLoopbackAddress(r.RemoteAddress))
                .Take(maxEntries);

            foreach (var row in ordered)
            {
                if (!pidNames.TryGetValue(row.ProcessId, out var procName))
                {
                    procName = ResolveProcessName(row.ProcessId);
                    pidNames[row.ProcessId] = procName;
                }

                results.Add(new NetworkConnectionSummary
                {
                    Protocol = "TCP",
                    LocalAddress = row.LocalAddress,
                    LocalPort = row.LocalPort,
                    RemoteAddress = row.RemoteAddress,
                    RemotePort = row.RemotePort,
                    RemoteHost = ResolveRemoteHostCached(row.RemoteAddress),
                    State = row.State,
                    ProcessId = row.ProcessId,
                    ProcessName = procName
                });
            }
        }
        catch
        {
            // Fallback to IPGlobalProperties if GetExtendedTcpTable fails
            try
            {
                var tcpConnections = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
                foreach (var conn in tcpConnections.Take(maxEntries))
                {
                    var remoteIp = conn.RemoteEndPoint.Address.ToString();
                    results.Add(new NetworkConnectionSummary
                    {
                        Protocol = "TCP",
                        LocalAddress = conn.LocalEndPoint.Address.ToString(),
                        LocalPort = conn.LocalEndPoint.Port,
                        RemoteAddress = remoteIp,
                        RemotePort = conn.RemoteEndPoint.Port,
                        RemoteHost = ResolveRemoteHostCached(remoteIp),
                        State = conn.State.ToString()
                    });
                }
            }
            catch
            {
                // Non-fatal if network stack query fails
            }
        }
        return results;
    }

    private static string ResolveProcessName(int pid)
    {
        if (pid <= 0) return "System";
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return $"pid-{pid}";
        }
    }

    private static bool IsLoopbackAddress(string ip) =>
        ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0" || ip == "::";

    private static string ResolveRemoteHostCached(string ipStr)
    {
        if (string.IsNullOrWhiteSpace(ipStr) || IsLoopbackAddress(ipStr))
            return string.Empty;

        if (ReverseDnsCache.TryGetValue(ipStr, out var cached))
            return cached;

        if (ReverseDnsCache.Count > 512)
            ReverseDnsCache.Clear();

        string resolved = string.Empty;
        try
        {
            if (IPAddress.TryParse(ipStr, out var ip) && !IPAddress.IsLoopback(ip))
            {
                var task = Dns.GetHostEntryAsync(ip);
                if (task.Wait(150))
                    resolved = task.Result.HostName ?? string.Empty;
            }
        }
        catch
        {
            resolved = string.Empty;
        }

        ReverseDnsCache[ipStr] = resolved;
        return resolved;
    }

    private sealed record TcpPidRow(string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State, int ProcessId);

    private static List<TcpPidRow> GetTcpTableWithOwningPid()
    {
        var list = new List<TcpPidRow>();
        int bufferSize = 0;
        const int AF_INET = 2;
        const int TCP_TABLE_OWNER_PID_ALL = 5;

        _ = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (bufferSize <= 0) return list;

        IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint ret = GetExtendedTcpTable(tcpTablePtr, ref bufferSize, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 0) return list;

            int numEntries = Marshal.ReadInt32(tcpTablePtr);
            IntPtr rowPtr = IntPtr.Add(tcpTablePtr, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                var stateName = ((TcpState)row.state).ToString();
                if (row.remoteAddr != 0 && stateName != "Listen")
                {
                    var localIp = new IPAddress(row.localAddr).ToString();
                    var remoteIp = new IPAddress(row.remoteAddr).ToString();
                    int localPort = (int)(((row.localPort & 0xFF) << 8) | ((row.localPort >> 8) & 0xFF));
                    int remotePort = (int)(((row.remotePort & 0xFF) << 8) | ((row.remotePort >> 8) & 0xFF));
                    list.Add(new TcpPidRow(localIp, localPort, remoteIp, remotePort, stateName, (int)row.owningPid));
                }
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(tcpTablePtr);
        }

        return list;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public uint owningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    public static bool IsWindowsFirewallEnabled()
    {
        try
        {
            var profiles = new[]
            {
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
                @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"
            };

            foreach (var path in profiles)
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                if (key?.GetValue("EnableFirewall") is int val && val == 1)
                    return true;
            }
        }
        catch
        {
            // Ignore registry read failure
        }
        return false;
    }

    private static string ComputeSelfSha256()
    {
        try
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
                return "unknown";
            using var stream = File.OpenRead(exePath);
            var hash = SHA256.HashData(stream);
            return Convert.ToHexString(hash).ToLowerInvariant();
        }
        catch
        {
            return "unknown";
        }
    }

    private static bool TrySampleCpuTimes(out ulong idle, out ulong kernel, out ulong user, out bool ok)
    {
        ok = GetSystemTimes(out var idleFt, out var kernelFt, out var userFt);
        idle = ((ulong)idleFt.dwHighDateTime << 32) | idleFt.dwLowDateTime;
        kernel = ((ulong)kernelFt.dwHighDateTime << 32) | kernelFt.dwLowDateTime;
        user = ((ulong)userFt.dwHighDateTime << 32) | userFt.dwLowDateTime;
        return ok;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetSystemTimes(out FILETIME lpIdleTime, out FILETIME lpKernelTime, out FILETIME lpUserTime);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS
    {
        public byte ACLineStatus;
        public byte BatteryFlag;
        public byte BatteryLifePercent;
        public byte SystemStatusFlag;
        public int BatteryLifeTime;
        public int BatteryFullLifeTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS lpSystemPowerStatus);

    public static (int? BatteryPercent, bool? IsCharging, string PowerSource) CollectPowerStatus()
    {
        try
        {
            if (!GetSystemPowerStatus(out var s))
                return (null, null, "Unknown");

            bool noBattery = (s.BatteryFlag & 128) != 0 || s.BatteryLifePercent == 255;
            bool ac = s.ACLineStatus == 1;
            if (noBattery)
                return (null, ac, "AC Power (Desktop / No Battery)");

            int pct = Math.Clamp((int)s.BatteryLifePercent, 0, 100);
            bool charging = (s.BatteryFlag & 8) != 0 || ac;
            return (pct, charging, charging ? "AC Power / Charging" : "On Battery");
        }
        catch
        {
            return (null, null, "Unknown");
        }
    }

    public static (bool InUse, string AppName) CollectCapabilityUsage(string capabilityName)
    {
        try
        {
            var roots = new List<RegistryKey> { Registry.CurrentUser };
            var openedUserRoots = new List<RegistryKey>();

            try
            {
                foreach (var sid in Registry.Users.GetSubKeyNames())
                {
                    if (sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) && !sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                    {
                        var sub = Registry.Users.OpenSubKey(sid);
                        if (sub != null)
                        {
                            openedUserRoots.Add(sub);
                            roots.Add(sub);
                        }
                    }
                }

                foreach (var root in roots)
                {
                    var found = ScanConsentStoreRoot(root, capabilityName);
                    if (found.InUse) return found;
                }
            }
            finally
            {
                foreach (var r in openedUserRoots) r.Dispose();
            }
        }
        catch
        {
            // Registry permission failure
        }
        return (false, string.Empty);
    }

    private static (bool InUse, string AppName) ScanConsentStoreRoot(RegistryKey userRoot, string capabilityName)
    {
        string basePath = $@"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capabilityName}";
        using var baseKey = userRoot.OpenSubKey(basePath);
        if (baseKey == null) return (false, string.Empty);

        foreach (var subName in baseKey.GetSubKeyNames())
        {
            if (string.Equals(subName, "NonPackaged", StringComparison.OrdinalIgnoreCase))
            {
                using var npKey = baseKey.OpenSubKey("NonPackaged");
                if (npKey == null) continue;
                foreach (var npSub in npKey.GetSubKeyNames())
                {
                    using var appKey = npKey.OpenSubKey(npSub);
                    if (IsConsentSubkeyCurrentlyActive(appKey))
                    {
                        var parts = npSub.Split('#', StringSplitOptions.RemoveEmptyEntries);
                        return (true, parts.Length > 0 ? parts[^1] : npSub);
                    }
                }
            }
            else
            {
                using var appKey = baseKey.OpenSubKey(subName);
                if (IsConsentSubkeyCurrentlyActive(appKey))
                {
                    var shortName = subName.Split('_')[0];
                    return (true, shortName);
                }
            }
        }

        return (false, string.Empty);
    }

    private static bool IsConsentSubkeyCurrentlyActive(RegistryKey? key)
    {
        if (key == null) return false;
        if (key.GetValue("LastUsedTimeStart") is long start && start > 0)
        {
            if (key.GetValue("LastUsedTimeStop") is long stop)
                return stop == 0;
            return true;
        }
        return false;
    }

    public static string CollectLocationStatus()
    {
        var (inUse, app) = CollectCapabilityUsage("location");
        if (inUse)
            return $"Active ({app})";

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location");
            var val = key?.GetValue("Value")?.ToString();
            if (string.Equals(val, "Deny", StringComparison.OrdinalIgnoreCase))
                return "Disabled (Windows Privacy Off)";
            if (string.Equals(val, "Allow", StringComparison.OrdinalIgnoreCase))
                return "Enabled (Standby)";
        }
        catch { }

        return "Standby";
    }

    public static string CollectFirewallProfilesSummary()
    {
        try
        {
            static string ReadState(string subKey)
            {
                using var k = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{subKey}");
                return (k?.GetValue("EnableFirewall") is int v && v == 1) ? "ON" : "OFF";
            }
            return $"Domain:{ReadState("DomainProfile")} | Private:{ReadState("StandardProfile")} | Public:{ReadState("PublicProfile")}";
        }
        catch
        {
            return "Unknown";
        }
    }
}
