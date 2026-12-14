using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DnsQuery;

internal sealed class DeviceIntegration
{
    private const string Domain = "dns.test";
    private readonly string _directory = Directory.CreateTempSubdirectory("dnsquery-").FullName;
    private readonly byte[] _query = Helpers.CreateDnsQuery(Domain);
    private readonly List<string> _tokens = [];
    private byte[] _certificate = [];
    private int _https, _tls;

    private static void Check(bool success, [CallerLineNumber] int line = 0)
    {
        if (!success) throw new Exception($"Device integration check failed at line {line}.");
    }

    private ProcessStartInfo Command(params string[] args)
    {
        var info = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = _directory, RedirectStandardOutput = true, RedirectStandardError = true,
            UseShellExecute = false, CreateNoWindow = true
        };
        info.ArgumentList.Add(typeof(DnsAccess).Assembly.Location);
        foreach (var arg in args) info.ArgumentList.Add(arg);
        info.Environment["DnsAccess__Domain"] = Domain;
        info.Environment["DnsAccess__ClientsFile"] = Path.Combine(_directory, "clients");
        return info;
    }

    private async Task<string> Devices(string command, bool fails = false)
    {
        using var process = Process.Start(Command(["devices", .. command.Split(' ')]))!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30)); }
        finally { if (!process.HasExited) process.Kill(); }
        Check((process.ExitCode == 0) != fails);
        Check(!_tokens.Any((await error).Contains));
        return (await output).Trim();
    }

    private async Task<string> Add(string args)
    {
        var host = await Devices("add " + args);
        Check(host.Length == 27 + Domain.Length && host[26..] == "." + Domain);
        Check(host[..26].All(c => c is >= 'a' and <= 'z' or >= '2' and <= '7'));
        _tokens.Add(host[..26]);
        return host;
    }

    public static async Task RunAsync()
    {
        var test = new DeviceIntegration();
        try { await test.Run(); }
        finally { Directory.Delete(test._directory, recursive: true); }
    }

    private async Task Run()
    {
        await Devices("init");
        var probe = File.ReadAllText(Path.Combine(_directory, "probe-token")).Trim();
        _tokens.Add(probe);
        await Devices("init");
        var pc = await Add("pc doh");
        var phone = await Add("phone dot");
        var expired = await Add("expired doh 1");
        var blocked = await Add("blocked doh");
        await Devices("disable blocked");
        var registry = Path.Combine(_directory, "clients");
        var before = File.ReadAllText(registry);
        Check(!_tokens.Any(before.Contains));
        await Devices("add PC doh", fails: true);
        await Devices("revoke probe", fails: true);
        await Devices("add invalid dot -1", fails: true);
        Check(File.ReadAllText(registry) == before);
        var list = await Devices("list");
        Check(list.Contains("blocked doh off -") && !_tokens.Any(list.Contains));
        await Devices("enable blocked");
        Check((await Devices("list")).Contains("blocked doh on -"));
        await Devices("disable blocked");

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + Domain, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Domain);
        san.AddDnsName("*." + Domain);
        request.CertificateExtensions.Add(san.Build());
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        _certificate = cert.RawData;
        File.WriteAllBytes(Path.Combine(_directory, "test.pfx"), cert.Export(X509ContentType.Pfx, "fixture"));

        await using var upstream = await FakeDnsServer.StartAsync(IPAddress.Loopback);
        foreach (var mode in new[] { "Disabled", "Audit" })
        {
            await WithServer(mode, upstream, async () =>
            {
                Check(await Doh(Domain) == 200 && await Dot(Domain));
                Check(await Doh(pc, post: true) == 200 && await Dot(phone));
                Check(await Doh(Domain, path: "/" + pc[..26] + "/dns-query") == 404);
            });
        }

        await WithServer("Enforced", upstream, async () =>
        {
            var start = upstream.UdpQueries;
            var unknown = new string('z', 26) + "." + Domain;
            foreach (var host in new[] { Domain, phone, expired, blocked, unknown, "x." + pc })
                Check(await Doh(host) == 404 && await Doh(host, post: true) == 404);
            Check(await Doh("", authority: pc) == 404);
            Check(await Doh(pc, authority: pc + ":8443") == 404);
            Check(await Doh(pc, authority: probe + "." + Domain) == 404);
            Check(await Doh(pc, path: "/" + pc[..26] + "/dns-query") == 404);
            foreach (var host in new[] { "", Domain, pc, unknown, "x." + phone, phone + ".test" })
                Check(!await Dot(host));
            Check(upstream.UdpQueries == start);
            Check(await Doh(pc, authority: pc.ToUpperInvariant() + ":443") == 200);
            Check(await Doh(pc, post: true) == 200);
            Check(await Doh(pc) == 200);
            Check(await Doh(pc) == 429);
            Check(await Dot(phone.ToUpperInvariant(), checkQuota: true));
        });

        await Devices("revoke pc");
        var replacement = await Add("pc doh");
        Check(pc != replacement);
        await WithServer("Enforced", upstream, async () =>
        {
            var start = upstream.UdpQueries;
            Check(await Doh(pc) == 404 && upstream.UdpQueries == start);
            Check(await Doh(replacement) == 200 && await Dot(phone));
        });
    }

    private async Task WithServer(string mode, FakeDnsServer upstream, Func<Task> checks)
    {
        using var https = new TcpListener(IPAddress.IPv6Any, 0);
        using var tls = new TcpListener(IPAddress.IPv6Any, 0);
        https.Server.DualMode = tls.Server.DualMode = true;
        https.Start();
        tls.Start();
        _https = ((IPEndPoint)https.LocalEndpoint).Port;
        _tls = ((IPEndPoint)tls.LocalEndpoint).Port;
        var info = Command();
        info.Environment["DnsAccess__Mode"] = mode;
        info.Environment["DnsAccess__Burst"] = "3";
        info.Environment["DnsAccess__QueriesPerSecond"] = "1";
        info.Environment["DnsProxy__CertificatePath"] = "test.pfx";
        info.Environment["DnsProxy__CertificatePassword"] = "fixture";
        info.Environment["DnsProxy__BaseDnsServer"] = "127.0.0.1";
        info.Environment["DnsProxy__BaseDnsPort"] = upstream.EndPoint.Port.ToString();
        info.Environment["DnsProxy__DohPort"] = _https.ToString();
        info.Environment["DnsProxy__DotPort"] = _tls.ToString();
        info.Environment["Logging__LogLevel__Default"] = "Information";
        https.Stop();
        tls.Stop();
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            while (true)
            {
                Check(!process.HasExited);
                using var client = new TcpClient();
                try { await client.ConnectAsync(IPAddress.Loopback, _https, timeout.Token); break; }
                catch (SocketException) { await Task.Delay(50, timeout.Token); }
            }
            await checks();
        }
        finally
        {
            if (!process.HasExited) process.Kill();
            await process.WaitForExitAsync();
            var log = await output + await error;
            Check(!_tokens.Any(token => log.Contains(token, StringComparison.OrdinalIgnoreCase)));
        }
    }

    private async Task<SslStream> Connect(int port, string host, CancellationToken ct)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        SslStream? stream = null;
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, ct);
            stream = new SslStream(new NetworkStream(socket, ownsSocket: true));
            await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host.Length == 0 ? "127.0.0.1" : host,
                AllowTlsResume = false,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                    cert != null && cert.GetRawCertData().SequenceEqual(_certificate)
            }, ct);
            return stream;
        }
        catch { stream?.Dispose(); socket.Dispose(); throw; }
    }

    private async Task<int> Doh(string host, bool post = false, string? authority = null, string path = "/dns-query")
    {
        // Supply a pre-authenticated stream so SNI and HTTP Host can be varied independently.
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (_, ct) => await Connect(_https, host, ct)
        }) { Timeout = TimeSpan.FromSeconds(8) };
        if (!post) path += "?dns=" + Convert.ToBase64String(_query).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        using var request = new HttpRequestMessage(post ? HttpMethod.Post : HttpMethod.Get, "http://localhost" + path);
        request.Headers.Host = authority ?? host;
        if (post)
        {
            request.Content = new ByteArrayContent(_query);
            request.Content.Headers.ContentType = new("application/dns-message");
        }
        using var response = await http.SendAsync(request);
        if (response.IsSuccessStatusCode) CheckReply(await response.Content.ReadAsByteArrayAsync());
        return (int)response.StatusCode;
    }

    private async Task<bool> Dot(string host, bool checkQuota = false)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = timeout.Token;
        int replies = 0;
        try
        {
            await using var stream = await Connect(_tls, host, ct);
            var frame = new byte[_query.Length + 2];
            BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)_query.Length);
            _query.CopyTo(frame, 2);
            for (int i = 0; i < (checkQuota ? 4 : 1); i++)
            {
                await stream.WriteAsync(frame, ct);
                var prefix = new byte[2];
                await stream.ReadExactlyAsync(prefix, ct);
                var reply = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
                await stream.ReadExactlyAsync(reply, ct);
                CheckReply(reply);
                replies++;
            }
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException) { }
        if (checkQuota) Check(replies == 3);
        return replies > 0;
    }

    private void CheckReply(byte[] reply)
    {
        var expected = (byte[])_query.Clone();
        expected[2] |= 0x80;
        Check(reply.SequenceEqual(expected));
    }
}
