using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

internal static class Prerequisites
{
    public static async Task WaitAsync(Host host, IProgress<string> progress, CancellationToken token)
    {
        bool startRequested = false;
        for (int attempt = 1; ; attempt++)
        {
            token.ThrowIfCancellationRequested();
            try
            {
                if (host.Tunnel != "" && !TunnelUp(host.Tunnel))
                {
                    if (host.StartTunnel && !startRequested)
                    {
                        progress.Report($"{host.Name} · Starting WireGuard tunnel {host.Tunnel}");
                        var (code, _) = await RunAsync("sc.exe", ["start", "WireGuardTunnel$" + host.Tunnel], token);
                        if (code is not (0 or 1056)) // already running
                            throw new Win32Exception(code, $"Cannot start WireGuard tunnel {host.Tunnel}. {new Win32Exception(code).Message}");
                        startRequested = true;
                    }
                    throw new IOException($"WireGuard tunnel {host.Tunnel} is down.");
                }

                progress.Report($"{host.Name} · Checking name resolution");
                if (host.CheckNetBios)
                {
                    // Populate the cache first. A cold logon often has no entries yet.
                    await RunAsync("nbtstat.exe", ["/a", host.Name], token);
                    var (code, cache) = await RunAsync("nbtstat.exe", ["/c"], token);
                    if (code != 0 || !CacheMatches(cache, host.Name, host.ExpectedIp))
                        throw new IOException($"NetBIOS did not resolve {host.Name} uniquely to {host.ExpectedIp}.");
                }

                var addresses = await Dns.GetHostAddressesAsync(host.Name, token)
                    .WaitAsync(TimeSpan.FromSeconds(8), token);
                if (addresses.Length == 0 || addresses.Any(ip => !ip.Equals(IPAddress.Parse(host.ExpectedIp))))
                    throw new IOException($"Expected {host.ExpectedIp}. Windows returned {string.Join(", ", addresses.Select(a => a.ToString()))}.");
                if (host.Tunnel == "" || TunnelUp(host.Tunnel)) return;
                throw new IOException($"WireGuard tunnel {host.Tunnel} disconnected.");
            }
            catch (Exception ex) when (attempt < 5 && ex is IOException or TimeoutException or System.Net.Sockets.SocketException)
            {
                progress.Report($"{host.Name} · {ex.Message} Retrying ({attempt}/4)…");
                await Task.Delay(TimeSpan.FromSeconds(attempt * 2), token);
            }
        }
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
