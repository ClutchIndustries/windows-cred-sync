using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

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
                int code = await StartTunnelAsync(host.Tunnel, token);
                if (code is not (0 or 1056)) // already running
                    throw new Win32Exception(code, $"Cannot start WireGuard tunnel {host.Tunnel}. {new Win32Exception(code).Message}");
            }
            throw new IOException($"WireGuard tunnel {host.Tunnel} is down.");
        }

        string? pin = null;
        if (host.ManageLmhosts && host.Addresses.Count > 0)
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
        IPAddress[] addresses;
        try { addresses = await Dns.GetHostAddressesAsync(host.Name, token).WaitAsync(TimeSpan.FromSeconds(8), token); }
        catch (SocketException ex) { throw new IOException($"Windows lookup failed ({ex.SocketErrorCode}). {ex.Message}", ex); }
        catch (TimeoutException ex) { throw new IOException($"Windows lookup for {host.Name} timed out after 8 seconds.", ex); }
        log?.Invoke($"Windows addresses · {Describe(addresses)}");
        VerifyResolution(host, addresses, pin);
    }

    private static string Describe<T>(T[] values) => values.Length == 0 ? "none" : string.Join(", ", values);

    internal static void VerifyResolution(HostEndpoint host, IPAddress[] addresses, string? pin)
    {
        if (addresses.Length == 0) throw new IOException($"Windows could not resolve {host.Name}.");
        if (host.ManageLmhosts && pin == null) return;
        string[] expected = pin == null ? host.Addresses.Select(a => a.Ip).ToArray() : [pin];
        if (expected.Length > 0 && addresses.Any(ip => !expected.Contains(ip.ToString())))
            throw new IOException($"Expected {Describe(expected)}. Windows returned {Describe(addresses)}. Check the configured addresses and active network.");
    }

    internal static bool TunnelUp(string name) =>
        NetworkInterface.GetAllNetworkInterfaces().Any(n =>
            n.Name.Equals(name, StringComparison.OrdinalIgnoreCase) &&
            n.Description.StartsWith("WireGuard", StringComparison.OrdinalIgnoreCase) &&
            n.OperationalStatus == OperationalStatus.Up);

    private static async Task<int> StartTunnelAsync(string tunnel, CancellationToken token)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            CreateNoWindow = true, UseShellExecute = false,
            ArgumentList = { "start", "WireGuardTunnel$" + tunnel }
        };
        using var process = Process.Start(info) ?? throw new IOException("Could not start sc.exe.");
        try
        {
            await process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(10), token);
            return process.ExitCode;
        }
        catch (TimeoutException ex)
        {
            if (!process.HasExited) process.Kill();
            throw new TimeoutException($"Starting WireGuard tunnel {tunnel} timed out after 10 seconds.", ex);
        }
        catch
        {
            if (!process.HasExited) process.Kill();
            throw;
        }
    }
}
