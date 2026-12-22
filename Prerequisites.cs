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
            string message = string.Join(" · ", failures);
            if (attempt == 5) throw new IOException(message);
            progress.Report($"{message} Retrying ({attempt}/4)…");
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
        string cache = "";
        if (host.CheckNetBios)
        {
            await RunAsync("nbtstat.exe", ["/a", host.Name], token);
            var result = await RunAsync("nbtstat.exe", ["/c"], token);
            if (result.Code != 0) throw new IOException("Could not read the NetBIOS cache.");
            cache = result.Output;
        }
        var addresses = await Dns.GetHostAddressesAsync(host.Name, token).WaitAsync(TimeSpan.FromSeconds(8), token);
        VerifyResolution(host, addresses, cache, pin);
        if (host.Tunnel != "" && !TunnelUp(host.Tunnel))
            throw new IOException($"WireGuard tunnel {host.Tunnel} disconnected.");
    }

    internal static void VerifyResolution(HostEndpoint host, IPAddress[] addresses, string cache, string? pin)
    {
        if (addresses.Length == 0) throw new IOException($"Windows could not resolve {host.Name}.");
        string[] expected = host.CheckNetBios ? (pin == null ? [] : [pin]) : host.Addresses.Select(a => a.Ip).ToArray();
        if (expected.Length > 0 && addresses.Any(ip => !expected.Contains(ip.ToString())))
            throw new IOException($"Expected {string.Join(", ", expected)}. Windows returned {string.Join(", ", addresses.Select(a => a.ToString()))}.");
        if (!host.CheckNetBios) return;

        var ipv4 = addresses.Where(ip => ip.AddressFamily == AddressFamily.InterNetwork).Distinct().ToArray();
        if (ipv4.Length != 1 || !CacheMatches(cache, host.Name, ipv4[0].ToString()))
            throw new IOException($"NetBIOS and Windows must agree on a single IPv4 address for {host.Name}.");
    }

    internal static bool CacheMatches(string cache, string name, string expected)
    {
        bool match = false;
        foreach (var line in cache.Split('\n'))
        {
            // Match only workstation/server records, irrespective of the localized type column.
            var row = Regex.Match(line, @"^\s*(\S+?)\s*<(?:00|20)>\s+.*?\b((?:\d{1,3}\.){3}\d{1,3})\b");
            if (!row.Success || !name.Equals(row.Groups[1].Value, StringComparison.OrdinalIgnoreCase)) continue;
            if (row.Groups[2].Value != expected) return false;
            match = true;
        }
        return match;
    }

    private static bool TunnelUp(string name) =>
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
        catch
        {
            if (!process.HasExited) process.Kill();
            throw;
        }
    }
}
