using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Connections.Features;
using DnsQuery;

if (args is ["devices", ..])
    return DeviceCommand.Run(args[1..]);

if (args is ["forwarder"])
{
    var host = Host.CreateApplicationBuilder();
    AddForwarder(host.Services, host.Configuration, true);
    await host.Build().RunAsync();
    return 0;
}

var builder = WebApplication.CreateBuilder(args);
AddForwarder(builder.Services, builder.Configuration, false);
var options = DnsProxyOptions.FromConfiguration(builder.Configuration);
options.Validate();
var accessOptions = builder.Configuration.GetSection("DnsAccess").Get<AccessOptions>() ?? new();
// Both the authority and legacy paths may contain credentials.
builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.None);
builder.Services.AddSingleton(accessOptions);
builder.Services.AddSingleton<DnsAccess>();

var certificate = X509CertificateLoader.LoadPkcs12FromFile(
    options.CertificatePath,
    options.CertificatePassword);

builder.WebHost.ConfigureKestrel(serverOptions =>
{
    serverOptions.Limits.MaxRequestBodySize = options.MaxDnsMessageSize;
    serverOptions.Limits.MaxConcurrentConnections = options.MaxDohConnections;
    serverOptions.Listen(IPAddress.IPv6Any, options.DohPort, listenOptions =>
        listenOptions.UseHttps(https =>
        {
            // Explicit selection also populates ITlsHandshakeFeature.HostName on SChannel.
            https.OnAuthenticate = (_, ssl) => ssl.AllowTlsResume = accessOptions.Mode != AccessMode.Enforced;
            https.ServerCertificateSelector = (_, _) => certificate;
        }));
});

builder.Services.AddSingleton(options);
builder.Services.AddSingleton(certificate);
builder.Services.AddSingleton<IDnsResolver, UdpDnsResolver>();
builder.Services.AddHostedService<DnsOverTlsServer>();
builder.Services.AddRateLimiter(rateLimiterOptions =>
{
    rateLimiterOptions.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    rateLimiterOptions.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(_ =>
        RateLimitPartition.GetConcurrencyLimiter(
            "doh",
            _ => new ConcurrencyLimiterOptions
            {
                PermitLimit = options.MaxConcurrentDohRequests,
                QueueLimit = options.MaxQueuedDohRequests,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst
            }));
});

var app = builder.Build();
var access = app.Services.GetRequiredService<DnsAccess>();
if (accessOptions.Mode != AccessMode.Disabled)
{
    app.UseRouting();
    app.Use(async (context, next) =>
    {
        var client = access.Doh(context.Features.Get<ITlsHandshakeFeature>()?.HostName,
            context.Request.Host.Value ?? "");
        if (!access.Allow(client) || context.Request.Path.Value != "/dns-query")
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
        if (client is not null && !client.TryQuery() && access.Enforced)
        {
            context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            return;
        }
        await next(context);
    });
}
app.UseRateLimiter();
app.MapDnsOverHttps();

await app.RunAsync();
return 0;

static void AddForwarder(IServiceCollection services, IConfiguration config, bool required)
{
    if (!config.GetValue<bool>("DnsForwarder:Enabled"))
    {
        if (required) throw new InvalidOperationException("Set DnsForwarder:Enabled to true.");
        return;
    }
    var settings = config.GetSection("DnsForwarder").Get<DnsForwarderOptions>()!;
    settings.Validate();
    services.AddSingleton(settings);
    services.AddSingleton<EncryptedDnsResolver>();
    services.AddHostedService<DnsForwarderService>();
}
