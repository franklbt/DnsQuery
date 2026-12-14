using System.Collections.Frozen;
using System.Threading.RateLimiting;

namespace DnsQuery;

public enum AccessMode { Disabled, Audit, Enforced }

public sealed class AccessOptions
{
    public AccessMode Mode { get; init; }
    public string Domain { get; init; } = string.Empty;
    public string ClientsFile { get; init; } = "/etc/dnsquery/clients";
    public int QueriesPerSecond { get; init; } = 100;
    public int Burst { get; init; } = 300;
    public int Connections { get; init; } = 10;
}

// Immutable until a service restart. No unbounded maps indexed by attacker-controlled names.
public sealed class DnsAccess : IDisposable
{
    public sealed class Client(AccessOptions options, string name, bool enabled, long expires) : IDisposable
    {
        private long _lastUsed;
        private long _queries;
        public string Name { get; } = name;
        public long LastUsed => Interlocked.Read(ref _lastUsed);
        public long Queries => Interlocked.Read(ref _queries);
        public bool Active => enabled && DateTimeOffset.UtcNow.ToUnixTimeSeconds() < expires;

        private readonly TokenBucketRateLimiter _bucket = new(new TokenBucketRateLimiterOptions
        {
            TokenLimit = options.Burst, TokensPerPeriod = options.QueriesPerSecond,
            ReplenishmentPeriod = TimeSpan.FromSeconds(1), AutoReplenishment = true,
            QueueLimit = 0, QueueProcessingOrder = QueueProcessingOrder.OldestFirst
        });

        public SemaphoreSlim Slots { get; } = new(options.Connections, options.Connections);

        public bool TryQuery()
        {
            if (!Active) return false;
            Interlocked.Exchange(ref _lastUsed, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            Interlocked.Increment(ref _queries);
            using var lease = _bucket.AttemptAcquire();
            return lease.IsAcquired;
        }

        public void Dispose()
        {
            Slots.Dispose();
            _bucket.Dispose();
        }
    }

    private readonly FrozenDictionary<string, (string Protocol, Client Client)> _clients;
    private readonly ILogger<DnsAccess> _logger;
    private readonly string _suffix;
    private long _nextReport;
    private long _misses;
    public AccessOptions Options { get; }
    public bool Enforced => Options.Mode == AccessMode.Enforced;

    public DnsAccess(AccessOptions options, ILogger<DnsAccess> logger)
    {
        _logger = logger;
        Options = options;
        _suffix = "." + options.Domain;
        var clients = new Dictionary<string, (string Protocol, Client Client)>(StringComparer.OrdinalIgnoreCase);
        if (!Enum.IsDefined(options.Mode) || options.Burst < 1 || options.QueriesPerSecond < 1 || options.Connections < 1)
            throw new InvalidOperationException("Invalid DNS access mode or limits.");
        if (options.Mode != AccessMode.Disabled)
        {
            if (string.IsNullOrWhiteSpace(options.ClientsFile) ||
                !ValidDomain(options.Domain))
                throw new InvalidOperationException("Set DnsAccess:Domain and DnsAccess:ClientsFile.");
            foreach (var device in Device.Read(options.ClientsFile))
                clients.Add(device.Digest, (device.Protocol, new Client(options, device.Name, device.Enabled, device.Expires)));
            if (clients.Count == 0) throw new InvalidOperationException("No DNS clients configured.");
        }
        _clients = clients.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    internal static bool ValidDomain(string? domain) =>
        domain is { Length: > 0 and <= 226 } && domain.All(char.IsAscii) && !domain.EndsWith('.') &&
        Uri.CheckHostName(domain) == UriHostNameType.Dns;

    internal static bool ValidToken(string token) =>
        token.Length == 26 && token.All(c => c is >= 'a' and <= 'z' or >= '2' and <= '7');

    public Client? Dot(string? host) => Find(host, "dot");

    public Client? Doh(string? sni, string authority)
    {
        if (authority.EndsWith(":443", StringComparison.Ordinal)) authority = authority[..^4];
        return authority.Equals(sni, StringComparison.OrdinalIgnoreCase) ? Find(sni, "doh") : null;
    }

    private Client? Find(string? host, string protocol)
    {
        if (Options.Mode == AccessMode.Disabled || host is null || host.Length != 26 + _suffix.Length || !host.All(char.IsAscii) ||
            !host.EndsWith(_suffix, StringComparison.OrdinalIgnoreCase)) return null;
        var token = host[..26].ToLowerInvariant();
        if (!ValidToken(token)) return null;
        var hash = Device.Hash(token);
        return _clients.TryGetValue(hash, out var entry) && entry.Client.Active && (entry.Protocol == "both" || entry.Protocol == protocol)
            ? entry.Client : null;
    }

    public bool Allow(Client? client)
    {
        if (Options.Mode == AccessMode.Disabled || client != null) return true;
        Interlocked.Increment(ref _misses);
        long now = Environment.TickCount64, due = Interlocked.Read(ref _nextReport);
        if (now >= due && Interlocked.CompareExchange(ref _nextReport, now + 60000, due) == due)
            _logger.LogWarning("DNS access {Mode}: {Misses} unrecognized requests or connections since last report.",
                Options.Mode, Interlocked.Exchange(ref _misses, 0));
        return !Enforced;
    }

    public void Dispose()
    {
        foreach (var entry in _clients.Values) entry.Client.Dispose();
    }
}
