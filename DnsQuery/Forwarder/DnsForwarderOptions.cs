using System.Net;
using System.Net.Quic;

namespace DnsQuery;

public sealed class DnsForwarderOptions
{
    public bool Enabled { get; init; }
    public string ListenAddress { get; init; } = "127.0.0.1";
    public int ListenPort { get; init; } = 5053;
    public string Protocol { get; init; } = "DoH";
    public int HttpVersion { get; init; } = 3;
    public UpstreamOptions[] Upstreams { get; init; } = [];
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(2);
    public int MaxConcurrentQueries { get; init; } = 256;

    public void Validate()
    {
        if (!Enabled) return;
        if (!IPAddress.TryParse(ListenAddress, out var address) || !IPAddress.IsLoopback(address)
            || ListenPort is < 1 or > 65535 || MaxConcurrentQueries is < 1 or > 4096
            || Timeout < TimeSpan.FromMilliseconds(10) || Timeout > TimeSpan.FromMinutes(1)
            || Protocol is not ("DoH" or "DoT") || HttpVersion is not (2 or 3) || Upstreams.Length == 0)
            throw new InvalidOperationException("Invalid DnsForwarder settings. Use loopback and at least one encrypted upstream.");

        foreach (var target in Upstreams)
        {
            if (!Uri.TryCreate(target.Endpoint, UriKind.Absolute, out var uri)
                || uri.Scheme != (Protocol == "DoH" ? "https" : "tls")
                || uri.HostNameType != UriHostNameType.Dns || uri.IsLoopback
                || uri.Port is < 1 or > 65535 || uri.UserInfo != "" || uri.Fragment != ""
                || (Protocol == "DoT" && uri.PathAndQuery != "/")
                || target.BootstrapAddresses.Length == 0
                || target.BootstrapAddresses.Any(s => !IPAddress.TryParse(s, out var ip)
                    || IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)))
                throw new InvalidOperationException("Invalid DnsForwarder endpoint or bootstrap addresses.");
        }
        if (Protocol == "DoH" && HttpVersion == 3 && !QuicConnection.IsSupported)
            throw new PlatformNotSupportedException("HTTP/3 requires QUIC support. Check MsQuic or explicitly configure HttpVersion 2.");
    }
}

public sealed class UpstreamOptions
{
    public string Endpoint { get; init; } = "";
    public string[] BootstrapAddresses { get; init; } = [];
}
