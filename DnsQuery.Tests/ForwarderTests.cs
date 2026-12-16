using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DnsQuery;
using Microsoft.Extensions.Logging.Abstractions;

internal static class ForwarderTests
{
    static void Check(bool ok)
    {
        if (!ok) throw new InvalidDataException("Forwarder assertion failed");
    }

    public static async Task RunAsync()
    {
        new DnsForwarderOptions().Validate();
        var target = new UpstreamOptions { Endpoint = "https://resolver.example/dns-query", BootstrapAddresses = ["192.0.2.1"] };
        foreach (var bad in new DnsForwarderOptions[]
        {
            new() { Enabled = true },
            new() { Enabled = true, ListenAddress = "0.0.0.0", Upstreams = [target] },
            new() { Enabled = true, Protocol = "UDP", Upstreams = [target] },
            new() { Enabled = true, Upstreams = [new() { Endpoint = target.Endpoint, BootstrapAddresses = ["::1"] }] }
        })
        {
            try { bad.Validate(); throw new Exception("Invalid configuration accepted"); }
            catch (InvalidOperationException) { }
        }
        byte[] query = Helpers.CreateDnsQuery("test.example");
        byte[] reply = new byte[65536];
        byte[] edns = [..query, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0];
        edns[11] = 1;
        Check(DnsWire.UdpLimit(edns) == 1232 && DnsWire.UdpLimit(query) == 512);
        Check(DnsWire.QuestionEnd(query.AsSpan(0, query.Length - 1)) == 0);
        DnsWire.Error(query, reply, 2);
        reply[13] ^= 1;
        Check(!DnsWire.Matches(query, reply));
        using var failed = new EncryptedDnsResolver(TimeSpan.FromSeconds(1), new Fake(-1));
        Check(await failed.ResolveAsync(query, reply, default) == query.Length && reply[3] == 0x82);

        using var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var endpoint = (IPEndPoint)probe.LocalEndpoint;
        probe.Stop();
        var options = new DnsForwarderOptions { Enabled = true, ListenPort = endpoint.Port, HttpVersion = 2, Upstreams = [target] };
        options.Validate();
        var last = new Fake(1);
        using var resolver = new EncryptedDnsResolver(options.Timeout, new Fake(-1), new Fake(3), last);
        await resolver.ResolveAsync(query, reply, default);
        Check(reply[3] == 0x83 && last.Count == 0);

        using var large = new EncryptedDnsResolver(options.Timeout, new Fake(600));
        using var service = new DnsForwarderService(options, large, NullLogger<DnsForwarderService>.Instance);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var token = limit.Token;
        await service.StartAsync(token);
        try
        {
            using var tcp = new TcpClient();
            while (!tcp.Connected)
            {
                try { await tcp.ConnectAsync(endpoint, token); }
                catch (SocketException) { await Task.Delay(20, token); }
            }
            await Task.WhenAll(Enumerable.Range(0, 16).Select(async _ =>
            {
                using var udp = new UdpClient();
                await udp.SendAsync(query, endpoint, token);
                var result = await udp.ReceiveAsync(token);
                Check(DnsMessage.IsTruncated(result.Buffer) && DnsWire.Matches(query, result.Buffer));
            }));
            var stream = tcp.GetStream();
            BinaryPrimitives.WriteUInt16BigEndian(reply, (ushort)query.Length);
            await stream.WriteAsync(reply.AsMemory(0, 2), token);
            await stream.WriteAsync(query, token);
            await stream.ReadExactlyAsync(reply.AsMemory(0, 2), token);
            Check(BinaryPrimitives.ReadUInt16BigEndian(reply) == 600);
            await stream.ReadExactlyAsync(reply.AsMemory(0, 600), token);
            Check(DnsWire.Matches(query, reply));
        }
        finally { await service.StopAsync(token); }
    }

    sealed class Fake(int result) : EncryptedDnsResolver.ITransport
    {
        public int Count;
        public ValueTask<int> SendAsync(Memory<byte> query, Memory<byte> reply, CancellationToken token)
        {
            Interlocked.Increment(ref Count);
            if (result < 0) throw new IOException();
            query.CopyTo(reply);
            reply.Span[2] |= 128;
            reply.Span[3] = (byte)(128 | (result > 15 ? 0 : result));
            return ValueTask.FromResult(Math.Max(query.Length, result));
        }
        public void Dispose() { }
    }
}
