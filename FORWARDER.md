# Optional encrypted DNS forwarder

The existing server accepts DoH and DoT and sends queries to a local resolver.
The forwarder does the reverse. It accepts standard DNS over loopback UDP
and TCP, then sends it to an encrypted upstream. It is disabled by default.

```text
DoH / DoT clients -> DNSQuery server -> Pi-hole :53 -> forwarder :5053 -> DoH / DoT
LAN DNS clients ----------------------> Pi-hole :53
```

Pi-hole still owns filtering and caching. LAN DNS clients still use plain DNS
on their first hop. Any process on the host can use the loopback forwarder
directly and bypass filtering. Use a trusted host.

## Configuration

Add this section to appsettings.json or set equivalent environment variables
such as `DnsForwarder__Enabled=true`. The example uses Cloudflare Families
with malware blocking. Choose a provider whose filtering policy you want.

```json
{
  "DnsForwarder": {
    "Enabled": true,
    "ListenAddress": "127.0.0.1",
    "ListenPort": 5053,
    "Protocol": "DoH",
    "HttpVersion": 3,
    "Timeout": "00:00:02.800",
    "MaxConcurrentQueries": 256,
    "Upstreams": [
      {
        "Endpoint": "https://security.cloudflare-dns.com/dns-query",
        "BootstrapAddresses": ["1.1.1.2", "1.0.0.2"]
      }
    ]
  }
}
```

* Run `DnsQuery forwarder` for a standalone worker without a server certificate.
  Use a separate working directory and configuration for this mode. Alternatively
  enable the section in the main server to run both in one process. Choose one.
* Keep `DnsProxy:BaseDnsPort` on the filtering resolver (usually 53).
  Choose a free loopback address and port for the forwarder. IPv6 loopback
  is supported. Never publish this port.
* DoH uses TLS 1.3, binary POST and exact HTTP/3 by default. Allow UDP 443
  and install MsQuic on Linux. For HTTP/2 over TCP set `HttpVersion` to 2.
  There is no automatic version downgrade or plain DNS fallback.
* For DoT set `Protocol` to `DoT` and replace the entire upstream list with
  e.g. `[{"Endpoint":"tls://dns.quad9.net:853","BootstrapAddresses":["9.9.9.9","149.112.112.112"]}]`.
  DoT uses pooled TLS 1.3 sessions. HTTP settings do not affect DoT.
* Supply literal bootstrap IPs for every provider. The endpoint hostname
  identifies the TLS peer. Resolving it through the system could loop back
  into the forwarder. HTTP redirects, proxies and cookies are disabled.
* Addresses are tried in configuration order within one deadline (default
  2 seconds, shared across addresses). Keep it below the caller's timeout.
  Cold TLS setup can take longer than a warm request. A valid DNS answer,
  including NXDOMAIN, ends the search. Exhausted transports return SERVFAIL.
* The concurrency limit applies across both listeners. Excess UDP packets
  are dropped and excess TCP connections closed. Only single-question
  standard queries are supported. Oversized UDP answers set TC for TCP retry.

## Hybrid key exchange on Raspberry Pi OS Bookworm ARM64

HTTP/3 alone does not guarantee post-quantum key exchange. The portable
application uses the platform TLS provider. The optional deployment below
pins a private OpenSSL 3.5 build and a patched MsQuic 2.6.5 to
`X25519MLKEM768`. The stock MsQuic OpenSSL backend in that release explicitly
overrides the configured groups. The build script replaces that override
and fails if the source changes. Review and maintain these native dependencies
separately from OS updates. Rebuild and test when security fixes ship.
Certificate authentication still depends on the provider's certificate
chain and can use traditional signatures.

Publish the executable using the README instructions. On the Pi, use a
fresh directory containing the published executable, appsettings.json
and the repository's deploy directory. Install the build prerequisites
listed in the script. Run the build as a regular user.

```bash
bash deploy/build-hybrid-arm64.sh
d=/opt/dnsquery-forwarder
sudo install -d "$d/lib"
sudo install -m755 DnsQuery "$d/"
sudo install -m644 native-build/lib/{libssl.so.3,libcrypto.so.3,libmsquic.so.2} "$d/lib/"
sudo install -m644 appsettings.json deploy/strict.cnf "$d/"
sudo install -m644 deploy/dnsquery-forwarder.service /etc/systemd/system/
(cd "$d" && sha256sum lib/* strict.cnf | sudo tee native.sha256)
sudo systemctl daemon-reload
sudo systemctl enable --now dnsquery-forwarder
sudo journalctl -u dnsquery-forwarder -n 20
```

The unit checks the local library hashes at startup. Keep that directory
root-owned. The service uses a private temporary home for .NET. Verify
that the loaded libraries come from the expected directory with
`sudo grep -E 'lib(crypto|ssl|msquic)' /proc/$(systemctl show -p MainPID --value dnsquery-forwarder)/maps`.

For the separate incoming server, deploy/inbound.cnf lists the hybrid group
first and retains traditional groups for older clients. To opt in, install
it alongside strict.cnf and set the same LD_LIBRARY_PATH, SSL_CERT_DIR and
SSL_CERT_FILE as the worker in a dnsquery.service drop-in. Set OPENSSL_CONF
to /opt/dnsquery-forwarder/inbound.cnf. Restart and verify clients. Using
strict.cnf for the server will exclude clients without hybrid support.
Remove the drop-in and restart before removing those libraries.

## Pi-hole without the web interface

Test both transports before changing DNS. Check for NOERROR and an answer.

```bash
dig @127.0.0.1 -p 5053 example.com
dig @127.0.0.1 -p 5053 example.org AAAA +tcp
```

**Pi-hole 5**. Back up /etc/pihole/setupVars.conf and
/etc/dnsmasq.d/01-pihole.conf. Replace the numbered PIHOLE_DNS entries
with only `PIHOLE_DNS_1=127.0.0.1#5053`. In 01-pihole.conf replace global
upstream server entries with only `server=127.0.0.1#5053`. Keep no-resolv,
local zones and any intentional conditional routes. Check other dnsmasq
fragments for extra upstreams. Run `sudo pihole-FTL dnsmasq-test` then
`sudo systemctl restart pihole-FTL`.

**Pi-hole 6**. Record `sudo pihole-FTL --config dns.upstreams`, then use
`sudo pihole-FTL --config dns.upstreams '["127.0.0.1#5053"]'`.
Containers must share the same network namespace to use loopback.

Verify `dig @127.0.0.1 example.net`, a known blocked domain and a client
through the incoming server. Inspect Pi-hole's active nameserver log.
For a small live benchmark run
`dotnet run -c Release --project DnsQuery.Benchmarks -- forwarder 100 8 5053`
on the same host. This sends 100 example.com requests with eight workers
and includes network latency. Respect provider limits.

**Rollback**. Restore both v5 files and restart FTL, or restore the original
v6 upstream array. Verify DNS first, then disable the worker with
`sudo systemctl disable --now dnsquery-forwarder` or set Enabled to false
and restart the combined server. Leaving Pi-hole pointed at a stopped
worker will break uncached external lookups.
