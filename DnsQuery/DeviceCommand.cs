namespace DnsQuery;

internal static class DeviceCommand
{
    private const string Usage = """
        DnsQuery devices init
        DnsQuery devices list
        DnsQuery devices add NAME doh|dot [UNIX_EXPIRY]
        DnsQuery devices enable|disable|revoke NAME
        """;

    public static int Run(string[] args)
    {
        if (args is [] or ["--help"] or ["-h"])
        {
            Console.WriteLine(Usage);
            return 0;
        }
        try
        {
            Execute(args);
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                                   or System.ComponentModel.Win32Exception or ArgumentException)
        {
            Console.Error.WriteLine($"Device administration failed. {ex.Message}");
            return 1;
        }
    }

    private static void Execute(string[] args)
    {
        // Read only the access settings. Do not execute shell input or load the TLS private key.
        var settings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        const string env = "/etc/dnsquery/dnsquery.env";
        if (File.Exists(env))
        {
            foreach (var line in File.ReadLines(env))
            {
                var pair = line.Split('=', 2, StringSplitOptions.TrimEntries);
                if (pair.Length == 2 && pair[0] is "DnsAccess__Domain" or "DnsAccess__ClientsFile")
                    settings[pair[0]] = pair[1].Trim('"', '\'');
            }
        }
        string? Setting(string key) => Environment.GetEnvironmentVariable(key) ?? settings.GetValueOrDefault(key);
        var path = Path.GetFullPath(Setting("DnsAccess__ClientsFile") ?? new AccessOptions().ClientsFile);
        var directory = Path.GetDirectoryName(path)!;
        var probe = Path.Combine(directory, "probe-token");
        if (Path.GetFileName(path) is "probe-token" or ".client-lock")
            throw new InvalidOperationException("Reserved registry filename.");

        using var session = new FileStream(Path.Combine(directory, ".client-lock"),
            FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        List<Device> devices = File.Exists(path) ? Device.Read(path) : [];
        void Save() => DeviceRegistry.Write(path, string.Concat(devices.Select(d =>
            $"{d.Name} {d.Protocol} {d.Digest} {d.Status}\n")), registry: true);

        if (args is ["init"] && devices.Count == 0)
        {
            if (!File.Exists(probe))
                DeviceRegistry.Write(probe, DeviceRegistry.NewToken() + "\n", registry: false);
            devices.Add(new Device("probe", "both", ProbeDigest(probe), true, long.MaxValue));
            Save();
            return;
        }

        if (devices.Count == 0) throw new InvalidOperationException("Run 'DnsQuery devices init' first.");
        var digest = ProbeDigest(probe);
        if (!devices.Any(d => d.Name == "probe" && d.Protocol == "both" && d.Digest == digest && d.Enabled &&
                              d.Expires == long.MaxValue))
            throw new InvalidOperationException("Restore the matching registry and probe-token.");
        if (args is ["init"]) return;
        if (args is ["list"])
        {
            Console.WriteLine("NAME PROTOCOL ENABLED UNIX_EXPIRY");
            foreach (var d in devices) Console.WriteLine($"{d.Name} {d.Protocol} {d.Status}");
            return;
        }
        if (args.Length < 2 || !Device.ValidName(args[1]) || args[1].Equals("probe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(Usage);

        var name = args[1];
        var index = devices.FindIndex(d => d.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        switch (args)
        {
            case ["add", _, "dot" or "doh"]:
            case ["add", _, "dot" or "doh", _]:
                if (index >= 0) throw new InvalidOperationException("Device already exists.");
                var domain = Setting("DnsAccess__Domain");
                if (!DnsAccess.ValidDomain(domain))
                    throw new InvalidOperationException("Set DnsAccess__Domain in dnsquery.env.");
                var expiry = args.Length == 4 ? Device.ParseExpiry(args[3]) : long.MaxValue;
                var token = DeviceRegistry.NewToken();
                devices.Add(new Device(name, args[2], Device.Hash(token), true, expiry));
                Save();
                Console.WriteLine($"{token}.{domain}");
                break;
            case ["enable" or "disable" or "revoke", _]:
                if (index < 0) throw new InvalidOperationException("Unknown device.");
                if (args[0] == "revoke") devices.RemoveAt(index);
                else devices[index] = devices[index] with { Enabled = args[0] == "enable" };
                Save();
                break;
            default:
                throw new InvalidOperationException(Usage);
        }
        Console.Error.WriteLine("Restart DNSQuery to apply changes and close existing sessions.");
    }

    private static string ProbeDigest(string path)
    {
        var token = File.ReadAllText(path).Trim();
        if (!DnsAccess.ValidToken(token)) throw new InvalidOperationException("Invalid probe-token.");
        return Device.Hash(token);
    }
}
