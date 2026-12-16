using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace DnsQuery;

public sealed class DnsForwarderService(DnsForwarderOptions options, EncryptedDnsResolver resolver,
    ILogger<DnsForwarderService> logger) : BackgroundService
{
    private readonly IPEndPoint local = new(IPAddress.Parse(options.ListenAddress), options.ListenPort);
    private readonly SemaphoreSlim slots = new(options.MaxConcurrentQueries);
    private readonly SemaphoreSlim connections = new(Math.Min(64, options.MaxConcurrentQueries));

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var udp = new Socket(local.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        using var tcp = new TcpListener(local);
        udp.Bind(local);
        tcp.Start();
        using var shutdown = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var a = ReceiveAsync(udp, shutdown.Token);
        var b = AcceptAsync(tcp, shutdown.Token);
        await Task.WhenAny(a, b);
        await shutdown.CancelAsync();
        try { await Task.WhenAll(a, b); }
        finally
        {
            for (int i = 0; i < Math.Min(64, options.MaxConcurrentQueries); i++) await connections.WaitAsync();
            for (int i = 0; i < options.MaxConcurrentQueries; i++) await slots.WaitAsync();
        }
    }

    private async Task ReceiveAsync(Socket socket, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            var data = ArrayPool<byte>.Shared.Rent(65536);
            SocketReceiveFromResult result;
            try { result = await socket.ReceiveFromAsync(data.AsMemory(), SocketFlags.None, local, stop); }
            catch { ArrayPool<byte>.Shared.Return(data); throw; }
            if (DnsWire.QuestionEnd(data.AsSpan(0, result.ReceivedBytes)) == 0 || !slots.Wait(0))
            {
                ArrayPool<byte>.Shared.Return(data);
                continue;
            }
            _ = ReplyAsync(socket, result, data, stop);
        }
    }

    private async Task ReplyAsync(Socket socket, SocketReceiveFromResult result, byte[] data, CancellationToken stop)
    {
        var reply = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            var query = data.AsMemory(0, result.ReceivedBytes);
            int n = await resolver.ResolveAsync(query, reply, stop);
            if (n > DnsWire.UdpLimit(query.Span)) n = DnsWire.Error(query.Span, reply, 0);
            await socket.SendToAsync(reply.AsMemory(0, n), SocketFlags.None, result.RemoteEndPoint, stop);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
        catch (Exception ex) { logger.LogWarning("UDP forwarding failed ({Type})", ex.GetType().Name); }
        finally
        {
            ArrayPool<byte>.Shared.Return(data);
            ArrayPool<byte>.Shared.Return(reply);
            slots.Release();
        }
    }

    private async Task AcceptAsync(TcpListener listener, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            var client = await listener.AcceptTcpClientAsync(stop);
            if (connections.Wait(0)) _ = ServeAsync(client, stop);
            else client.Dispose();
        }
    }

    private async Task ServeAsync(TcpClient client, CancellationToken stop)
    {
        var query = ArrayPool<byte>.Shared.Rent(65536);
        var reply = ArrayPool<byte>.Shared.Rent(65536);
        try
        {
            client.NoDelay = true;
            var stream = client.GetStream();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            while (!stop.IsCancellationRequested)
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(15));
                if (!await StreamProtocol.ReadExactlyOrEofAsync(stream, query.AsMemory(0, 2), timeout.Token)) break;
                int length = BinaryPrimitives.ReadUInt16BigEndian(query);
                var packet = query.AsMemory(0, length);
                await stream.ReadExactlyAsync(packet, timeout.Token);
                if (DnsWire.QuestionEnd(packet.Span) == 0 || !slots.Wait(0)) break;
                int n;
                timeout.CancelAfter(options.Timeout + TimeSpan.FromSeconds(1));
                try { n = await resolver.ResolveAsync(packet, reply, timeout.Token); }
                finally { slots.Release(); }
                BinaryPrimitives.WriteUInt16BigEndian(query, (ushort)n);
                await stream.WriteAsync(query.AsMemory(0, 2), timeout.Token);
                await stream.WriteAsync(reply.AsMemory(0, n), timeout.Token);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException) { }
        catch (Exception ex) { logger.LogWarning("TCP forwarding failed ({Type})", ex.GetType().Name); }
        finally
        {
            client.Dispose();
            ArrayPool<byte>.Shared.Return(query);
            ArrayPool<byte>.Shared.Return(reply);
            connections.Release();
        }
    }
}
