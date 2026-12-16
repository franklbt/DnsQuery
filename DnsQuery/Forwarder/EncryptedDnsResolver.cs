using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace DnsQuery;

public sealed class EncryptedDnsResolver : IDisposable
{
    private readonly ITransport[] transports;
    private readonly TimeSpan timeout;

    private readonly ILogger<EncryptedDnsResolver>? log;
    private long nextLog;

    public EncryptedDnsResolver(DnsForwarderOptions options, ILogger<EncryptedDnsResolver>? logger = null)
    {
        log = logger;
        timeout = options.Timeout;
        transports = options.Upstreams.SelectMany(u => u.BootstrapAddresses.Select(ip =>
        {
            var uri = new Uri(u.Endpoint);
            var address = IPAddress.Parse(ip);
            return options.Protocol == "DoH"
                ? (ITransport)new DohUpstream(uri, address, options.HttpVersion)
                : new DotUpstream(uri, address);
        })).ToArray();
    }

    // One deadline for all attempts. Reserve time for the remaining addresses.
    public async ValueTask<int> ResolveAsync(Memory<byte> query, Memory<byte> reply, CancellationToken stop)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(timeout);
        for (int i = 0; i < transports.Length; i++)
        {
            using var attempt = i == transports.Length - 1 ? null :
                CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
            attempt?.CancelAfter(timeout / transports.Length);
            try
            {
                int n = await transports[i].SendAsync(query, reply, attempt?.Token ?? deadline.Token);
                if (n <= ushort.MaxValue && DnsWire.Matches(query.Span, reply.Span[..n])) return n;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or SocketException
                or AuthenticationException or OperationCanceledException or InvalidDataException)
            {
                long now = Environment.TickCount64;
                long next = Volatile.Read(ref nextLog);
                if (!stop.IsCancellationRequested && now >= next &&
                    Interlocked.CompareExchange(ref nextLog, now + 30000, next) == next)
                    log?.LogWarning("Encrypted upstream {Index} failed ({Type}, {Cause}, {Code})",
                        i, ex.GetType().Name, ex.GetBaseException().GetType().Name, ex.GetBaseException().HResult);
                if (deadline.IsCancellationRequested) break;
            }
        }
        return DnsWire.Error(query.Span, reply.Span, 2);
    }

    public void Dispose()
    {
        foreach (var t in transports) t.Dispose();
    }

    internal EncryptedDnsResolver(TimeSpan limit, params ITransport[] targets)
    {
        timeout = limit;
        transports = targets;
    }

    internal interface ITransport : IDisposable
    {
        ValueTask<int> SendAsync(Memory<byte> query, Memory<byte> reply, CancellationToken token);
    }

    private sealed class DohUpstream(Uri uri, IPAddress ip, int version) : ITransport
    {
        // Literal destination prevents recursive system DNS, including for QUIC.
        // Host supplies the original authority for SNI and certificate verification.
        private readonly Uri destination = new UriBuilder(uri) { Host = ip.ToString() }.Uri;
        private readonly HttpClient client = new(new SocketsHttpHandler
        {
            UseProxy = false, UseCookies = false, AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
            SslOptions = new() { EnabledSslProtocols = SslProtocols.Tls13 }
        }) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };

        public async ValueTask<int> SendAsync(Memory<byte> query, Memory<byte> reply, CancellationToken token)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, destination)
            {
                Version = version == 3 ? HttpVersion.Version30 : HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ReadOnlyMemoryContent(query)
            };
            request.Headers.Host = uri.Authority;
            request.Headers.TryAddWithoutValidation("Accept", "application/dns-message");
            request.Content.Headers.TryAddWithoutValidation("Content-Type", "application/dns-message");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
            response.EnsureSuccessStatusCode();
            if (!string.Equals(response.Content.Headers.ContentType?.MediaType, "application/dns-message",
                    StringComparison.OrdinalIgnoreCase) || response.Content.Headers.ContentLength > ushort.MaxValue)
                throw new InvalidDataException();
            var stream = await response.Content.ReadAsStreamAsync(token);
            int length = 0;
            while (length < reply.Length)
            {
                int read = await stream.ReadAsync(reply[length..], token);
                if (read == 0) return length;
                length += read;
            }
            throw new InvalidDataException();
        }
        public void Dispose() => client.Dispose();
    }

    private sealed class DotUpstream(Uri uri, IPAddress ip) : ITransport
    {
        // Exclusive leases avoid transaction ID collisions between simultaneous clients.
        private readonly ConcurrentQueue<(SslStream Stream, long Since)> idle = new();
        private readonly IPEndPoint endpoint = new(ip, uri.Port);
        public async ValueTask<int> SendAsync(Memory<byte> query, Memory<byte> reply, CancellationToken token)
        {
            SslStream? stream = null;
            try
            {
                while (idle.TryDequeue(out var item))
                {
                    if (Environment.TickCount64 - item.Since < 15000) { stream = item.Stream; break; }
                    item.Stream.Dispose();
                }
                if (stream == null)
                {
                    var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try { await socket.ConnectAsync(endpoint, token); }
                    catch { socket.Dispose(); throw; }
                    stream = new SslStream(new NetworkStream(socket, ownsSocket: true));
                    await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                    {
                        TargetHost = uri.IdnHost, EnabledSslProtocols = SslProtocols.Tls13
                    }, token);
                }
                BinaryPrimitives.WriteUInt16BigEndian(reply.Span, (ushort)query.Length);
                await stream.WriteAsync(reply[..2], token);
                await stream.WriteAsync(query, token);
                await stream.ReadExactlyAsync(reply[..2], token);
                int n = BinaryPrimitives.ReadUInt16BigEndian(reply.Span);
                await stream.ReadExactlyAsync(reply[..n], token);
                if (!DnsWire.Matches(query.Span, reply.Span[..n])) throw new InvalidDataException();
                idle.Enqueue((stream, Environment.TickCount64));
                stream = null;
                return n;
            }
            finally { stream?.Dispose(); }
        }
        public void Dispose()
        {
            while (idle.TryDequeue(out var item)) item.Stream.Dispose();
        }
    }
}
