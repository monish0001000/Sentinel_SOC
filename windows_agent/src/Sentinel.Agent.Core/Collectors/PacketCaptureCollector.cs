using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Logging;
using Sentinel.Agent.Core.Models;

namespace Sentinel.Agent.Core.Collectors;

/// <summary>
/// Captures real IPv4 packets via Win32 raw sockets (SIO_RCVALL) when running as
/// LocalSystem/Administrator, decodes L3/L4/DNS/HTTP/TLS-SNI headers, and correlates
/// each packet with OS socket process attribution and browser navigation history.
/// </summary>
public sealed class PacketCaptureCollector : IDisposable
{
    private const int SioRcvAll = unchecked((int)0x98000001);
    private readonly ILogger<PacketCaptureCollector>? _logger;
    private readonly BrowserAttributionCollector _browserAttr;
    private readonly ConcurrentQueue<CapturedPacketRecord> _ring = new();
    private readonly ConcurrentDictionary<string, string> _dnsIpCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _connLock = new();

    private List<NetworkConnectionSummary> _latestConnections = new();
    private CancellationTokenSource? _cts;
    private Task? _captureTask;
    private long _packetCounter;
    private long _droppedByRingLimit;

    public event Action<byte[], DateTimeOffset, string>? OnPacketCaptured;

    public string CaptureMode { get; private set; } = "initializing";
    public string InterfaceName { get; private set; } = string.Empty;
    public string LocalIpAddress { get; private set; } = string.Empty;
    public long TotalCapturedCount => Interlocked.Read(ref _packetCounter);
    public long DroppedCount => Interlocked.Read(ref _droppedByRingLimit);

    public PacketCaptureCollector(
        BrowserAttributionCollector browserAttribution,
        ILogger<PacketCaptureCollector>? logger = null)
    {
        _browserAttr = browserAttribution;
        _logger = logger;
    }

    public void UpdateConnectionsSnapshot(List<NetworkConnectionSummary> connections)
    {
        lock (_connLock)
        {
            _latestConnections = connections;
        }
    }

    public void Start()
    {
        if (_captureTask != null) return;
        _cts = new CancellationTokenSource();
        _captureTask = Task.Run(() => CaptureLoopAsync(_cts.Token));
    }

    public List<CapturedPacketRecord> GetRecentPackets(int maxCount = 80)
    {
        var all = _ring.ToArray();
        if (all.Length <= maxCount) return all.ToList();
        return all[^maxCount..].ToList();
    }

    private async Task CaptureLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var targets = ResolveActiveIpv4Interfaces();
            if (targets.Count == 0)
            {
                CaptureMode = "no_active_ipv4_interface";
                InterfaceName = string.Empty;
                LocalIpAddress = string.Empty;
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                continue;
            }

            InterfaceName = string.Join(", ", targets.Select(t => t.Name).Distinct(StringComparer.OrdinalIgnoreCase));
            LocalIpAddress = targets[0].Ip.ToString();

            var nicTasks = targets
                .Select(t => CaptureOnInterfaceAsync(t.Name, t.Ip, ct))
                .ToList();

            await Task.WhenAll(nicTasks);

            if (!ct.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    private async Task CaptureOnInterfaceAsync(string nicName, IPAddress localIp, CancellationToken ct)
    {
        Socket? raw = null;
        try
        {
            raw = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
            raw.Bind(new IPEndPoint(localIp, 0));
            raw.IOControl(SioRcvAll, BitConverter.GetBytes(1), BitConverter.GetBytes(0));
            raw.ReceiveBufferSize = 1024 * 1024;
            CaptureMode = "raw_socket_active";
            _logger?.LogInformation("Raw packet capture active on {Nic} ({Ip})", nicName, localIp);

            var buffer = new byte[65535];
            while (!ct.IsCancellationRequested)
            {
                int len;
                try
                {
                    len = await raw.ReceiveAsync(new ArraySegment<byte>(buffer), SocketFlags.None, ct);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
                {
                    continue;
                }

                if (len < 20) continue;
                var ipBytes = new byte[len];
                Buffer.BlockCopy(buffer, 0, ipBytes, 0, len);

                var pktNo = Interlocked.Increment(ref _packetCounter);
                var ts = DateTimeOffset.UtcNow;
                var decoded = DecodeIpv4Packet(ipBytes, pktNo, ts, nicName);
                if (decoded != null)
                {
                    EnrichWithAttribution(decoded);
                    try
                    {
                        OnPacketCaptured?.Invoke(ipBytes, ts, nicName);
                    }
                    catch
                    {
                        // Never let sink subscriber break raw socket capture
                    }
                    _ring.Enqueue(decoded);
                    while (_ring.Count > 160 && _ring.TryDequeue(out _))
                    {
                        Interlocked.Increment(ref _droppedByRingLimit);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            if (CaptureMode == "initializing")
            {
                CaptureMode = $"unavailable: {ex.Message}";
            }
            _logger?.LogWarning(ex, "Raw socket capture interrupted on {Nic} ({Ip}); will retry.", nicName, localIp);
        }
        finally
        {
            try { raw?.Close(); } catch { /* ignore */ }
            raw?.Dispose();
        }
    }

    public CapturedPacketRecord? DecodeIpv4Packet(byte[] ipBytes, long packetNo, DateTimeOffset timestamp, string interfaceName)
    {
        if (ipBytes.Length < 20) return null;
        var version = (ipBytes[0] >> 4) & 0x0F;
        if (version != 4) return null;

        var ihl = (ipBytes[0] & 0x0F) * 4;
        if (ihl < 20 || ipBytes.Length < ihl) return null;

        var totalLength = (ipBytes[2] << 8) | ipBytes[3];
        var effectiveLen = Math.Min(ipBytes.Length, Math.Max(ihl, totalLength));
        var ttl = ipBytes[8];
        var protoNum = ipBytes[9];

        var srcIp = new IPAddress(new ReadOnlySpan<byte>(ipBytes, 12, 4)).ToString();
        var dstIp = new IPAddress(new ReadOnlySpan<byte>(ipBytes, 16, 4)).ToString();

        var record = new CapturedPacketRecord
        {
            PacketNo = packetNo,
            CapturedAtUtc = timestamp,
            SrcIp = srcIp,
            DstIp = dstIp,
            Ttl = ttl,
            LengthBytes = effectiveLen,
            InterfaceName = interfaceName
        };

        // Store exact captured IPv4 packet bytes (LINKTYPE_IPV4 = 228) without fabricating Ethernet MAC headers
        var capPayloadLen = Math.Min(effectiveLen, 65535);
        var rawIpv4 = new byte[capPayloadLen];
        Buffer.BlockCopy(ipBytes, 0, rawIpv4, 0, capPayloadLen);
        record.RawFrameBase64 = Convert.ToBase64String(rawIpv4);

        if (protoNum == 6 && effectiveLen >= ihl + 20) // TCP
        {
            record.TransportLayer = "TCP";
            record.Protocol = "TCP";
            record.SrcPort = (ipBytes[ihl] << 8) | ipBytes[ihl + 1];
            record.DstPort = (ipBytes[ihl + 2] << 8) | ipBytes[ihl + 3];
            record.SeqNum = (uint)((ipBytes[ihl + 4] << 24) | (ipBytes[ihl + 5] << 16) | (ipBytes[ihl + 6] << 8) | ipBytes[ihl + 7]);
            record.AckNum = (uint)((ipBytes[ihl + 8] << 24) | (ipBytes[ihl + 9] << 16) | (ipBytes[ihl + 10] << 8) | ipBytes[ihl + 11]);
            var dataOffset = ((ipBytes[ihl + 12] >> 4) & 0x0F) * 4;
            var flagsByte = ipBytes[ihl + 13];
            record.TcpFlags = FormatTcpFlags(flagsByte);

            var appOffset = ihl + Math.Max(20, dataOffset);
            if (effectiveLen > appOffset)
            {
                var appLen = effectiveLen - appOffset;
                var appSpan = new ReadOnlySpan<byte>(ipBytes, appOffset, appLen);
                record.PayloadPreview = BuildAsciiPreview(appSpan, 160);

                if (record.DstPort == 443 || record.SrcPort == 443 || (appLen > 5 && appSpan[0] == 0x16 && appSpan[1] == 0x03))
                {
                    record.Protocol = "TLS";
                    var (sni, tlsVer) = TryParseTlsClientHello(appSpan);
                    if (!string.IsNullOrEmpty(sni))
                    {
                        record.TlsSni = sni;
                        record.BrowserDomain = sni;
                        _dnsIpCache[dstIp] = sni;
                    }
                    if (!string.IsNullOrEmpty(tlsVer))
                        record.TlsVersion = tlsVer;
                }
                else if (record.DstPort == 80 || record.SrcPort == 80)
                {
                    record.Protocol = "HTTP";
                    TryParseHttpPlaintext(appSpan, record);
                }
                else if (record.DstPort == 22 || record.SrcPort == 22)
                {
                    record.Protocol = "SSH";
                }
                else if (record.DstPort == 3389 || record.SrcPort == 3389)
                {
                    record.Protocol = "RDP";
                }
            }
            else if (record.DstPort == 443 || record.SrcPort == 443)
            {
                record.Protocol = "TLS";
            }
        }
        else if (protoNum == 17 && effectiveLen >= ihl + 8) // UDP
        {
            record.TransportLayer = "UDP";
            record.Protocol = "UDP";
            record.SrcPort = (ipBytes[ihl] << 8) | ipBytes[ihl + 1];
            record.DstPort = (ipBytes[ihl + 2] << 8) | ipBytes[ihl + 3];
            var appOffset = ihl + 8;
            if (effectiveLen > appOffset)
            {
                var appSpan = new ReadOnlySpan<byte>(ipBytes, appOffset, effectiveLen - appOffset);
                record.PayloadPreview = BuildAsciiPreview(appSpan, 160);
                if (record.DstPort == 53 || record.SrcPort == 53)
                {
                    record.Protocol = "DNS";
                    TryParseDnsPacket(appSpan, record);
                }
                else if (record.DstPort == 443 || record.SrcPort == 443)
                {
                    record.Protocol = "QUIC";
                }
            }
        }
        else if (protoNum == 1)
        {
            record.TransportLayer = "ICMP";
            record.Protocol = "ICMP";
        }
        else
        {
            record.TransportLayer = $"IP/{protoNum}";
            record.Protocol = $"IP/{protoNum}";
        }

        return record;
    }

    private void EnrichWithAttribution(CapturedPacketRecord pkt)
    {
        NetworkConnectionSummary? matchedConn = null;
        lock (_connLock)
        {
            matchedConn = _latestConnections.FirstOrDefault(c =>
                (c.LocalPort == pkt.SrcPort && c.RemoteAddress == pkt.DstIp && c.RemotePort == pkt.DstPort) ||
                (c.LocalPort == pkt.DstPort && c.RemoteAddress == pkt.SrcIp && c.RemotePort == pkt.SrcPort) ||
                (c.LocalPort == pkt.SrcPort && pkt.SrcPort > 0) ||
                (c.LocalPort == pkt.DstPort && pkt.DstPort > 0));
        }

        if (matchedConn != null)
        {
            pkt.ProcessId = matchedConn.ProcessId;
            pkt.ProcessName = matchedConn.ProcessName ?? string.Empty;
            pkt.ConnectionState = matchedConn.State;
        }

        var knownDomain = !string.IsNullOrWhiteSpace(pkt.TlsSni)
            ? pkt.TlsSni
            : !string.IsNullOrWhiteSpace(pkt.BrowserDomain)
                ? pkt.BrowserDomain
                : (_dnsIpCache.TryGetValue(pkt.DstIp, out var cachedDst) ? cachedDst :
                   (_dnsIpCache.TryGetValue(pkt.SrcIp, out var cachedSrc) ? cachedSrc : string.Empty));

        if (!string.IsNullOrWhiteSpace(knownDomain))
            pkt.BrowserDomain = knownDomain;

        if (pkt.Protocol == "HTTP" && !string.IsNullOrWhiteSpace(pkt.BrowserUrl) && pkt.BrowserUrl != "UNKNOWN")
            return;

        var (url, domain, source) = _browserAttr.MatchNavigation(pkt.ProcessName, knownDomain, pkt.CapturedAtUtc);
        pkt.BrowserUrl = url;
        if (!string.IsNullOrWhiteSpace(domain))
            pkt.BrowserDomain = domain;
        pkt.UrlSource = source;
    }

    private static string FormatTcpFlags(byte b)
    {
        var flags = new List<string>(6);
        if ((b & 0x02) != 0) flags.Add("SYN");
        if ((b & 0x10) != 0) flags.Add("ACK");
        if ((b & 0x08) != 0) flags.Add("PSH");
        if ((b & 0x01) != 0) flags.Add("FIN");
        if ((b & 0x04) != 0) flags.Add("RST");
        if ((b & 0x20) != 0) flags.Add("URG");
        return flags.Count > 0 ? string.Join(",", flags) : "NONE";
    }

    private static string BuildAsciiPreview(ReadOnlySpan<byte> span, int maxChars)
    {
        var len = Math.Min(span.Length, maxChars);
        var sb = new StringBuilder(len);
        for (int i = 0; i < len; i++)
        {
            var c = span[i];
            sb.Append(c >= 32 && c <= 126 ? (char)c : '.');
        }
        return sb.ToString();
    }

    private static void TryParseHttpPlaintext(ReadOnlySpan<byte> span, CapturedPacketRecord record)
    {
        var text = Encoding.ASCII.GetString(span[..Math.Min(span.Length, 512)]);
        var lines = text.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0) return;

        var first = lines[0].Split(' ');
        if (first.Length >= 2 && (first[0] is "GET" or "POST" or "PUT" or "HEAD" or "DELETE" or "OPTIONS"))
        {
            var path = first[1];
            var hostLine = lines.FirstOrDefault(l => l.StartsWith("Host:", StringComparison.OrdinalIgnoreCase));
            var host = hostLine != null ? hostLine[5..].Trim() : record.DstIp;
            record.BrowserDomain = host;
            record.BrowserUrl = $"http://{host}{path}";
            record.UrlSource = "confirmed_http";
        }
    }

    private void TryParseDnsPacket(ReadOnlySpan<byte> span, CapturedPacketRecord record)
    {
        if (span.Length < 12) return;
        var qdCount = (span[4] << 8) | span[5];
        var anCount = (span[6] << 8) | span[7];
        var pos = 12;

        if (qdCount > 0 && TryReadDnsName(span, ref pos, out var qname))
        {
            record.DnsQuery = qname;
            record.BrowserDomain = qname;
            if (pos + 4 <= span.Length) pos += 4; // QTYPE + QCLASS
        }

        var answers = new List<string>();
        for (int i = 0; i < Math.Min(anCount, 8) && pos + 12 <= span.Length; i++)
        {
            if (!TryReadDnsName(span, ref pos, out _)) break;
            if (pos + 10 > span.Length) break;
            var rtype = (span[pos] << 8) | span[pos + 1];
            var rdLen = (span[pos + 8] << 8) | span[pos + 9];
            pos += 10;
            if (pos + rdLen > span.Length) break;

            if (rtype == 1 && rdLen == 4) // A record
            {
                var ip = new IPAddress(span.Slice(pos, 4)).ToString();
                answers.Add(ip);
                if (!string.IsNullOrWhiteSpace(record.DnsQuery))
                    _dnsIpCache[ip] = record.DnsQuery;
            }
            else if (rtype == 28 && rdLen == 16) // AAAA
            {
                var ip6 = new IPAddress(span.Slice(pos, 16)).ToString();
                answers.Add(ip6);
            }
            pos += rdLen;
        }
        if (answers.Count > 0)
            record.DnsAnswers = string.Join(", ", answers);
    }

    private static bool TryReadDnsName(ReadOnlySpan<byte> span, ref int pos, out string name)
    {
        var labels = new List<string>();
        var jumped = false;
        var jumpReturnPos = 0;
        var guard = 0;

        while (pos < span.Length && guard++ < 64)
        {
            var len = span[pos];
            if (len == 0)
            {
                if (!jumped) pos++;
                else pos = jumpReturnPos;
                name = string.Join(".", labels);
                return labels.Count > 0;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= span.Length) break;
                var offset = ((len & 0x3F) << 8) | span[pos + 1];
                if (!jumped) jumpReturnPos = pos + 2;
                jumped = true;
                pos = offset;
                continue;
            }
            pos++;
            if (pos + len > span.Length) break;
            labels.Add(Encoding.ASCII.GetString(span.Slice(pos, len)));
            pos += len;
        }
        name = string.Join(".", labels);
        return false;
    }

    private static (string Sni, string Version) TryParseTlsClientHello(ReadOnlySpan<byte> span)
    {
        if (span.Length < 43 || span[0] != 0x16 || span[5] != 0x01)
            return (string.Empty, string.Empty);

        var verMajor = span[1];
        var verMinor = span[2];
        var ver = (verMajor, verMinor) switch
        {
            (3, 1) => "TLS 1.0",
            (3, 2) => "TLS 1.1",
            (3, 3) => "TLS 1.2/1.3",
            (3, 4) => "TLS 1.3",
            _ => $"TLS {verMajor}.{verMinor}"
        };

        var pos = 5 + 4 + 2 + 32; // handshake hdr + client_ver + random
        if (pos >= span.Length) return (string.Empty, ver);
        var sessLen = span[pos];
        pos += 1 + sessLen;
        if (pos + 2 > span.Length) return (string.Empty, ver);
        var cipherLen = (span[pos] << 8) | span[pos + 1];
        pos += 2 + cipherLen;
        if (pos + 1 > span.Length) return (string.Empty, ver);
        var compLen = span[pos];
        pos += 1 + compLen;
        if (pos + 2 > span.Length) return (string.Empty, ver);
        var extTotalLen = (span[pos] << 8) | span[pos + 1];
        pos += 2;
        var extEnd = Math.Min(span.Length, pos + extTotalLen);

        while (pos + 4 <= extEnd)
        {
            var extType = (span[pos] << 8) | span[pos + 1];
            var extLen = (span[pos + 2] << 8) | span[pos + 3];
            pos += 4;
            if (pos + extLen > extEnd) break;
            if (extType == 0 && extLen >= 5) // SNI
            {
                var sniType = span[pos + 2];
                var sniLen = (span[pos + 3] << 8) | span[pos + 4];
                if (sniType == 0 && pos + 5 + sniLen <= extEnd)
                {
                    return (Encoding.ASCII.GetString(span.Slice(pos + 5, sniLen)), ver);
                }
            }
            pos += extLen;
        }
        return (string.Empty, ver);
    }

    private static List<(string Name, IPAddress Ip)> ResolveActiveIpv4Interfaces()
    {
        var physicalWithGateway = new List<(string Name, IPAddress Ip)>();
        var virtualWithGateway = new List<(string Name, IPAddress Ip)>();
        var others = new List<(string Name, IPAddress Ip)>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                var props = ni.GetIPProperties();
                var v4 = props.UnicastAddresses.FirstOrDefault(u =>
                {
                    if (u.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(u.Address))
                        return false;
                    var b = u.Address.GetAddressBytes();
                    // Skip APIPA 169.254.x.x unrouted link-local addresses
                    return !(b[0] == 169 && b[1] == 254);
                });
                if (v4 == null) continue;

                bool isVirtual =
                    ni.Name.Contains("vEthernet", StringComparison.OrdinalIgnoreCase) ||
                    ni.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase) ||
                    ni.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase) ||
                    ni.Description.Contains("VMware", StringComparison.OrdinalIgnoreCase);

                if (props.GatewayAddresses.Count > 0 && !isVirtual)
                {
                    physicalWithGateway.Add((ni.Name, v4.Address));
                }
                else if (props.GatewayAddresses.Count > 0)
                {
                    virtualWithGateway.Add((ni.Name, v4.Address));
                }
                else if (!isVirtual)
                {
                    others.Add((ni.Name, v4.Address));
                }
            }
        }
        catch { /* ignore */ }
        return physicalWithGateway.Concat(virtualWithGateway).Concat(others).Take(4).ToList();
    }

    public void Dispose()
    {
        _cts?.Cancel();
        try { _captureTask?.Wait(1000); } catch { /* ignore */ }
        _cts?.Dispose();
    }
}
