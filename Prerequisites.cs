using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

internal static class Prerequisites
{
    public static async Task<string> WaitAsync(Host host, IProgress<string> progress, CancellationToken token)
    {
        HashSet<string> requested = new(StringComparer.OrdinalIgnoreCase);
        for (int attempt = 1; ; attempt++)
        {
            List<string> failures = [];
            foreach (var endpoint in host.Endpoints)
            {
                token.ThrowIfCancellationRequested();
                try
                {
                    await CheckAsync(endpoint, requested, progress, token);
                    return endpoint.Name;
                }
                catch (Exception ex) when (ex is IOException or TimeoutException or SocketException or Win32Exception)
                {
                    failures.Add($"{endpoint.Name}: {ex.Message}");
                }
            }
            if (attempt == 5) throw new IOException(string.Join(Environment.NewLine, failures));
            progress.Report($"{host.Name} · Verification failed. Retrying ({attempt}/4)…");
            await Task.Delay(TimeSpan.FromSeconds(attempt * 2), token);
        }
    }

    private static async Task CheckAsync(HostEndpoint host, HashSet<string> requested, IProgress<string> progress, CancellationToken token)
    {
        if (host.Tunnel != "" && !TunnelUp(host.Tunnel))
        {
            if (host.StartTunnel && requested.Add(host.Tunnel))
            {
                progress.Report($"{host.Name} · Starting WireGuard tunnel {host.Tunnel}");
                var (code, _) = await RunAsync("sc.exe", ["start", "WireGuardTunnel$" + host.Tunnel], token);
                if (code is not (0 or 1056)) // already running
                    throw new Win32Exception(code, $"Cannot start WireGuard tunnel {host.Tunnel}. {new Win32Exception(code).Message}");
            }
            throw new IOException($"WireGuard tunnel {host.Tunnel} is down.");
        }

        string? pin = null;
        if (host.CheckNetBios && host.Addresses.Count > 0)
        {
            progress.Report($"{host.Name} · Checking pinned addresses");
            pin = await LmhostsClient.SendAsync($"CHECK {host.Name}", token, host.Addresses.Count);
            if (pin != null && !host.Addresses.Any(a => a.Ip == pin))
                throw new IOException("Machine settings changed during sync. Apply again.");
        }

        progress.Report($"{host.Name} · Checking {pin ?? "local resolution"}");
        await ResolveAsync(host, pin, token);
        if (host.Tunnel != "" && !TunnelUp(host.Tunnel))
            throw new IOException($"WireGuard tunnel {host.Tunnel} disconnected.");
    }

    internal static async Task ResolveAsync(HostEndpoint host, string? pin, CancellationToken token,
        Action<string>? log = null)
    {
        string[] cached = [];
        Exception? cacheError = null;
        if (host.CheckNetBios)
        {
            // A name query can warm the cache, but a valid reply need not leave a cache entry.
            try
            {
                var query = await RunAsync("nbtstat.exe", ["/a", host.Name], token);
                log?.Invoke($"nbtstat /a {host.Name} · exit {query.Code} · {RemoteNames(query.Output)}");
            }
            catch (Exception ex) when (ex is TimeoutException or Win32Exception or IOException)
            {
                log?.Invoke($"NetBIOS name query failed · {ex.Message}");
            }
            try
            {
                var result = await RunAsync("nbtstat.exe", ["/c"], token);
                if (result.Code != 0) throw new IOException($"nbtstat /c exited with code {result.Code}.");
                cached = CacheAddresses(result.Output, host.Name);
                log?.Invoke($"NetBIOS cache for {host.Name} · {Describe(cached)}");
            }
            catch (Exception ex) when (ex is TimeoutException or Win32Exception or IOException)
            {
                cacheError = ex;
                log?.Invoke($"NetBIOS cache unavailable · {ex.Message}");
            }
        }
        IPAddress[] addresses;
        try { addresses = await Dns.GetHostAddressesAsync(host.Name, token).WaitAsync(TimeSpan.FromSeconds(8), token); }
        catch (SocketException ex) { throw new IOException($"Windows lookup failed ({ex.SocketErrorCode}). {ex.Message}", ex); }
        catch (TimeoutException ex) { throw new IOException($"Windows lookup for {host.Name} timed out after 8 seconds.", ex); }
        log?.Invoke($"Windows addresses · {Describe(addresses)}");
        if (cacheError != null) throw new IOException($"Could not check the NetBIOS cache. {cacheError.Message}", cacheError);
        var ip = VerifyResolution(host, addresses, cached, pin);
        if (ip == null) return;

        log?.Invoke($"No cache record. Checking the name directly at {ip}…");
        var direct = await RunAsync("nbtstat.exe", ["/A", ip], token);
        var names = RemoteNames(direct.Output);
        log?.Invoke($"nbtstat /A {ip} · exit {direct.Code} · {names}");
        if (direct.Code != 0 || !HasComputerName(direct.Output, host.Name))
        {
            throw new IOException($"Windows resolved {host.Name} to {ip}, but there was no matching NetBIOS cache entry. " +
                $"Direct lookup at {ip} reported {names} (exit {direct.Code}). Check the computer's short name, " +
                "NetBIOS over TCP/IP and the network firewall. For DNS-only hosts, ask an administrator to clear NetBIOS verification.");
        }
    }

    private static string Describe<T>(T[] values) => values.Length == 0 ? "none" : string.Join(", ", values);

    // Return a direct lookup candidate only when there is no conflicting address evidence.
    internal static string? VerifyResolution(HostEndpoint host, IPAddress[] addresses, string[] cached, string? pin)
    {
        if (addresses.Length == 0) throw new IOException($"Windows could not resolve {host.Name}.");
        string[] expected = host.CheckNetBios ? (pin == null ? [] : [pin]) : host.Addresses.Select(a => a.Ip).ToArray();
        if (expected.Length > 0 && addresses.Any(ip => !expected.Contains(ip.ToString())))
            throw new IOException($"Expected {Describe(expected)}. Windows returned {Describe(addresses)}. Check the configured addresses and active network.");
        if (!host.CheckNetBios) return null;

        var ipv4 = addresses.Where(ip => ip.AddressFamily == AddressFamily.InterNetwork).Distinct().ToArray();
        if (ipv4.Length != 1)
            throw new IOException($"Windows returned {ipv4.Length} distinct IPv4 addresses ({Describe(addresses)}). " +
                $"NetBIOS cache returned {Describe(cached)}. Check for duplicate names or overlapping LAN and VPN records.");
        string ip = ipv4[0].ToString();
        if (cached.Length == 0) return ip;
        if (cached.Any(a => a != ip))
            throw new IOException($"Windows resolved {host.Name} to {ip}. NetBIOS cache returned {Describe(cached)}. " +
                "Check for stale LMHOSTS entries or another device using this name.");
        return null;
    }

    internal static string[] CacheAddresses(string cache, string name)
    {
        HashSet<string> addresses = [];
        foreach (var line in cache.Split('\n'))
        {
            // Match only workstation/server records, irrespective of the localized type column.
            var row = Regex.Match(line, @"^\s*(\S+?)\s*<(?:00|20)>(?!\s+GROUP\b)\s+.*?\b((?:\d{1,3}\.){3}\d{1,3})\b", RegexOptions.IgnoreCase);
            if (!row.Success || !name.Equals(row.Groups[1].Value, StringComparison.OrdinalIgnoreCase)) continue;
            addresses.Add(row.Groups[2].Value);
        }
        return addresses.ToArray();
    }

    // <00> can also be a workgroup. Accept it only when explicitly marked UNIQUE.
    private static IEnumerable<string> ComputerNames(string table) =>
        Regex.Matches(table, @"^[ \t]*(\S+?)[ \t]*<(?:20>(?![ \t]+GROUP\b)[ \t]+\S+|00>[ \t]+UNIQUE\b)",
                RegexOptions.Multiline | RegexOptions.IgnoreCase)
            .Select(m => m.Groups[1].Value).Distinct(StringComparer.OrdinalIgnoreCase);

    internal static bool HasComputerName(string table, string name) =>
        ComputerNames(table).Contains(name, StringComparer.OrdinalIgnoreCase);

    private static string RemoteNames(string table) =>
        ComputerNames(table).ToArray() is { Length: > 0 } names ? Describe(names) : "no computer names";

    internal static bool TunnelUp(string name) =>
        NetworkInterface.GetAllNetworkInterfaces().Any(n =>
            n.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
            n.Description.StartsWith("WireGuard", StringComparison.OrdinalIgnoreCase) &&
            n.OperationalStatus == OperationalStatus.Up);

    private static async Task<(int Code, string Output)> RunAsync(string command, string[] arguments, CancellationToken token)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, command))
        {
            CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true
        };
        foreach (string argument in arguments) info.ArgumentList.Add(argument);
        using var process = Process.Start(info) ?? throw new IOException($"Could not start {command}.");
        var output = process.StandardOutput.ReadToEndAsync(token);
        try
        {
            await process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(10), token);
            return (process.ExitCode, await output);
        }
        catch (TimeoutException ex)
        {
            if (!process.HasExited) process.Kill();
            throw new TimeoutException($"{command} {string.Join(" ", arguments)} timed out after 10 seconds.", ex);
        }
        catch
        {
            if (!process.HasExited) process.Kill();
            throw;
        }
    }
}
