# DNSQuery

DNSQuery serves DNS over HTTPS (TCP 443) and DNS over TLS (TCP 853)
on IPv4 and IPv6. It forwards queries to one resolver, by default the
local DNS service on port 53. It runs on .NET 10.

## Connect a device

Ask the operator for your device's private DNS hostname. Keep it private.
Anyone who knows it can reuse it. It may be visible in TLS SNI and local
settings. Ask for a replacement if it leaks.

- **Android** — Open Settings, Network and Internet, Private DNS. Choose
  Private DNS provider hostname, paste the supplied name and save.
- **Windows** — Run `.\configure-dns-windows.ps1` in an elevated PowerShell
  window. Paste the supplied hostname at the masked prompt. The script
  selects the active adapter or asks which one to use. It saves the previous
  profiles under LOCALAPPDATA with user encryption and verifies DoH for both
  IP families. UDP fallback stays disabled. On rotation run the script with
  the new name before revoking the old device.

## Run a server

Point your DNS records at the server and supply a PFX with its full chain.
Keep the PFX, password and client registry outside the checkout. The sample
systemd unit reads /etc/dnsquery/dnsquery.env. Restrict it to root (0600).
Use the service account's primary group for /etc/dnsquery (0750).

```ini
DnsProxy__CertificatePath=/etc/dnsquery/certificate.pfx
```

Set `DnsProxy__CertificatePassword` for a protected PFX and
`DnsProxy__BaseDnsServer` for a remote resolver. Other defaults are in
[the example configuration](DnsQuery/appsettings.Example.json).
Keep the upstream resolver private. Expose only the encrypted ports.
Restart the service after replacing its certificate.

## Optional encrypted DNS forwarder

Forward DNS from Pi-hole or another local resolver to DoH (HTTP/3 or HTTP/2)
or DoT. This is disabled by default. See the [configuration, hybrid TLS and
Pi-hole guide](FORWARDER.md).

## Manage devices with DNSQuery

The same executable runs the server and manages devices. Run
`DnsQuery devices --help` for the command list. Administration works without
starting a listener or loading a certificate. On Linux, run the commands
as root. The installation instructions below put `DnsQuery` on your PATH.

### First installation

Configure A and AAAA records for the base name and its wildcard. Obtain a
certificate covering both names via DNS-01 and automate renewal. In
`/etc/dnsquery/dnsquery.env`, set `DnsAccess__Domain` to the base name
without a wildcard, URL scheme or path. Set `DnsAccess__Mode=Audit` while
migrating existing clients. **Disabled and Audit both accept anonymous
queries.** Restrict network access during setup.

```bash
sudo DnsQuery devices init
sudo DnsQuery devices add laptop doh
sudo DnsQuery devices add phone dot
sudo DnsQuery devices list
sudo systemctl restart dnsquery
```

Save each hostname when `add` prints it. Give the hostname to just that
device. Use `doh` for Windows and `dot` for Android. The DoH template is
`https://<device-hostname>/dns-query`. The token belongs in the hostname only.
The optional last argument to `add` is an expiration time in Unix seconds.
For example, on Linux, `sudo DnsQuery devices add guest doh "$(date -d '+1 day' +%s)"`
creates a one-day credential.

After checking all devices and monitoring probes, set
`DnsAccess__Mode=Enforced` and restart the service. Verify that a registered
device resolves names and that the bare base name is denied.

### Disable, restore or revoke access

| Command | Effect |
| --- | --- |
| `sudo DnsQuery devices list` | Show names, protocols, enabled flags and expiry times. A dash means no expiry. |
| `sudo DnsQuery devices disable laptop` | Suspend access while retaining the identity. |
| `sudo DnsQuery devices enable laptop` | Restore a suspended identity without changing its expiry. |
| `sudo DnsQuery devices revoke laptop` | Remove the identity permanently. |

**Run `sudo systemctl restart dnsquery` after registry changes** to reload
the registry and terminate existing sessions. The list shows the on-disk
registry. The running service keeps its previous snapshot until restart.
If a hostname is lost, add a replacement under a new name, restart, migrate
the device, revoke the old identity and restart again.

### Upgrade from the standalone device script

Back up `/etc/dnsquery/clients` and `/etc/dnsquery/probe-token` together.
Install the new executable, run `sudo DnsQuery devices list` and check the
existing devices. No re-enrollment is necessary. Replace calls to the old
`devices` helper with `DnsQuery devices`, including in automation.

The CLI and server share the registry format. Each entry contains a name,
protocol and SHA-256 digest, optionally followed by `on` or `off` and an
expiry. Only the probe has a recoverable token on the server. The CLI
reads `DnsAccess__Domain` and `DnsAccess__ClientsFile` from the process
environment or, by default, the systemd environment file. If you override
the registry path, keep `probe-token` alongside it. On Linux the CLI uses
`/usr/bin/chgrp` to assign the directory group to the registry (0640).
The probe file stays private (0600).

Last use and counters are in memory. Defaults are 100 queries/s per device,
a burst of 300 and ten simultaneous DoT connections.

DoH uses the fixed path /dns-query. The SNI and HTTP authority must agree,
with only optional port 443. Preserve TLS through any upstream proxy.
Unauthorized requests return 404 and throttled requests return 429.
DoT checks the SNI and applies the quota on every message.

## Build, test, and benchmark

Install the .NET 10 SDK, then run:

```bash
dotnet build DnsQuery.sln -c Release -p:NuGetAudit=false
dotnet run --project DnsQuery.Tests/DnsQuery.Tests.csproj -c Release
dotnet run --project DnsQuery.Benchmarks/DnsQuery.Benchmarks.csproj -c Release -- 20000 128
```

The .NET test executable runs the device commands against a temporary
registry, generates a disposable TLS certificate and starts DNSQuery with
a local UDP resolver. It exercises DoH GET/POST and DoT, all three modes,
invalid hostnames, per-device quotas and rotation. No external test framework,
certificate generator or scripting runtime is required. A non-zero exit code
means at least one test failed. The benchmark prints JSON and includes its runtime,
architecture, concurrency, throughput, allocations, working set, and GC counts.
Run the same command on the Raspberry Pi to obtain ARM64 measurements; desktop
numbers are not Raspberry Pi estimates.

On Windows, startup and idle-process measurements are reproducible with:

```powershell
.\scripts\Measure-Startup.ps1 -Runs 5
```

## Publish and install on Raspberry Pi

```bash
dotnet publish DnsQuery/DnsQuery.csproj -c Release -r linux-arm64 \
  --self-contained true -p:NuGetAudit=false -o artifacts/linux-arm64
```

### Transfer from Windows with scp

Enable SSH on the Pi and use PowerShell with the Windows OpenSSH client.
Run the commands below from the project root (the folder containing `DnsQuery.sln`).
Replace `alice@raspberrypi.local` with your SSH username and the Pi's hostname
or LAN address. These commands copy the ARM64 executable and systemd unit.
Configure the upstream and certificate on the Pi as described above.

```powershell
dotnet publish DnsQuery/DnsQuery.csproj -c Release -r linux-arm64 --self-contained true -o artifacts/linux-arm64
$piTarget = 'alice@raspberrypi.local'
ssh $piTarget 'mkdir -p ~/dnsquery-upload'
scp ./artifacts/linux-arm64/DnsQuery ./deploy/dnsquery.service "${piTarget}:dnsquery-upload/"
ssh $piTarget
```

Run these commands in the SSH session as your regular login user. The installation
sets the service user to that account and systemd uses its primary group.

```bash
sudo install -d /opt/dnsquery
sudo install -m 0755 ~/dnsquery-upload/DnsQuery /opt/dnsquery/DnsQuery
sudo ln -sfn /opt/dnsquery/DnsQuery /usr/local/bin/DnsQuery
sed "s/^User=@SERVICE_USER@$/User=$(id -un)/" ~/dnsquery-upload/dnsquery.service | sudo tee /etc/systemd/system/dnsquery.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable dnsquery
sudo systemctl restart dnsquery
systemctl show dnsquery -p User -p ActiveState
```

The unit grants only the capability required to bind ports 443 and 853; do not
run the service as root. Make the certificate readable by your SSH login user
without making its private key world-readable. Restart the service after a
certificate renewal because certificates are loaded at startup.

### View the service logs

On the Raspberry Pi, show the last 80 DNSQuery log entries from the current boot:

```bash
sudo journalctl -u dnsquery -b -n 80 --no-pager
```

If the service keeps restarting, look for the error immediately before
`Main process exited`. To follow new entries live:

```bash
sudo journalctl -u dnsquery -f
```

Press Ctrl+C to leave the live view.

## Protocol behavior

- DoT reads the two-byte frame length and the DNS payload across any number of
  partial TCP/TLS reads, supports persistent connections and bounded pipelining,
  and applies handshake and idle timeouts.
- The upstream UDP dispatcher rewrites transaction IDs, correlates concurrent
  responses, ignores late responses, enforces an asynchronous timeout, and
  retries through DNS-over-TCP when Pi-hole sets the truncated bit.
- DoH implements GET and POST `/dns-query` with `application/dns-message`,
  bounded bodies, request cancellation, and concurrency limits.
- DoT and DoH listen dual-stack. The upstream socket uses the address family of
  the configured Pi-hole address.
