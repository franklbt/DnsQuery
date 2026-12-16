using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using DnsQuery;

internal static class ForwarderBenchmark
{
    // Explicit opt-in. Sends real queries to the configured loopback forwarder.
    public static async Task RunAsync(int count, int concurrency, int port)
    {
        if (count < 1 || concurrency < 1 || concurrency > count) throw new ArgumentOutOfRangeException();
        var times = new double[count];
        int next = -1;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var elapsed = Stopwatch.StartNew();
        await Task.WhenAll(Enumerable.Range(0, concurrency).Select(async _ =>
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(IPAddress.Loopback, port);
            byte[] data = Helpers.CreateDnsQuery("example.com"), reply = new byte[65536];
            int i;
            while ((i = Interlocked.Increment(ref next)) < count)
            {
                DnsMessage.WriteId(data, (ushort)i);
                long start = Stopwatch.GetTimestamp();
                await socket.SendAsync(data, SocketFlags.None, limit.Token);
                int n = await socket.ReceiveAsync(reply, SocketFlags.None, limit.Token);
                times[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                if (!DnsWire.Matches(data, reply.AsSpan(0, n)) || (reply[3] & 15) != 0)
                    throw new InvalidDataException("Failed DNS query.");
            }
        }));
        elapsed.Stop();
        Array.Sort(times);
        double Percentile(double p) => times[(int)Math.Ceiling(count * p) - 1];
        Console.WriteLine($"{count} requests, {concurrency} workers, {count / elapsed.Elapsed.TotalSeconds:F1} qps");
        Console.WriteLine($"ms: p50={Percentile(.50):F2} p95={Percentile(.95):F2} p99={Percentile(.99):F2}");
    }
}
