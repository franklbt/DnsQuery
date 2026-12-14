using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace DnsQuery;

internal sealed record Device(string Name, string Protocol, string Digest, bool Enabled, long Expires)
{
    internal static string Hash(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    internal static bool ValidName(string name) =>
        name.Length is >= 1 and <= 48 && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static long ParseExpiry(string value)
    {
        if (value == "-") return long.MaxValue;
        if (long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            && seconds is > 0 and <= 253402300799) return seconds;
        throw new InvalidOperationException("Expected a positive Unix timestamp or '-' for no expiry.");
    }

    internal string Status => $"{(Enabled ? "on" : "off")} {(Expires == long.MaxValue ? "-" : Expires.ToString(CultureInfo.InvariantCulture))}";

    internal static List<Device> Read(string path)
    {
        var devices = new List<Device>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length is not (3 or 5) || !ValidName(fields[0]) || !names.Add(fields[0]) ||
                fields[1] is not ("dot" or "doh" or "both") ||
                fields[2].Length != 64 || !fields[2].All(char.IsAsciiHexDigit) || !hashes.Add(fields[2]) ||
                (fields.Length == 5 && fields[3] is not ("on" or "off")))
                throw new InvalidOperationException("Invalid or duplicate DNS client entry.");
            devices.Add(new Device(fields[0], fields[1], fields[2].ToUpperInvariant(),
                fields.Length == 3 || fields[3] == "on", fields.Length == 3 ? long.MaxValue : ParseExpiry(fields[4])));
        }
        return devices;
    }
}

internal static class DeviceRegistry
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz234567";

    // Encode the same 128 random bits as the original unpadded Base32 registry.
    internal static string NewToken()
    {
        Span<byte> bytes = stackalloc byte[16];
        RandomNumberGenerator.Fill(bytes);
        Span<char> label = stackalloc char[26];
        int bits = 0, buffer = 0, index = 0;
        foreach (byte value in bytes)
        {
            buffer = (buffer << 8) | value;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                label[index++] = Alphabet[(buffer >> bits) & 31];
            }
        }
        label[index] = Alphabet[(buffer << (5 - bits)) & 31];
        return new string(label);
    }

    internal static void Write(string path, string content, bool registry)
    {
        var directory = Path.GetDirectoryName(path)!;
        var temp = Path.Combine(directory, Path.GetRandomFileName());
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = owner;
        var stream = new FileStream(temp, options);
        try
        {
            using (stream)
            {
                stream.Write(Encoding.UTF8.GetBytes(content));
                stream.Flush(flushToDisk: true);
            }
            if (registry && OperatingSystem.IsLinux())
            {
                // Inherit the service group even when root runs the command with umask 077.
                using var group = Process.Start(new ProcessStartInfo("/usr/bin/chgrp")
                {
                    ArgumentList = { "--reference=" + directory, "--", temp }
                })!;
                group.WaitForExit();
                if (group.ExitCode != 0) throw new IOException("Cannot set registry group.");
                File.SetUnixFileMode(temp, owner | UnixFileMode.GroupRead);
            }
            File.Move(temp, path, overwrite: registry);
        }
        finally { File.Delete(temp); }
    }
}
