using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;

namespace WindowsCredSync;

internal static class Probes
{
    internal static async Task<Destination> CheckAsync(Host host, ConnectionMethod method,
        bool allowStart, string? preferredIp, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (method.Kind == MethodKind.FixedIp)
            return new(method.Ip, null);

        if (method.Kind is MethodKind.Warp or MethodKind.WireGuard &&
            !NetworkInterface.GetAllNetworkInterfaces().Any(adapter => Routes.Matches(adapter, method)))
        {
            if (allowStart && method.Kind == MethodKind.WireGuard && method.StartTunnel)
                await StartTunnelAsync(method.Tunnel, token);
            throw new IOException($"{method.Label} is down or missing.");
        }

        string name = method.Lookup(host.Name);
        IPAddress[] addresses;
        int? localIndex = null;
        if (method.Kind == MethodKind.NetBios)
        {
            var local = await Discovery.NetBiosAsync(name, token);
            addresses = [local.Ip];
            localIndex = local.Index;
        }
        else if (method.Ip != "") addresses = [IPAddress.Parse(method.Ip)];
        else addresses = await NameLookup.ResolveAsync(host, name, token, host.UseLmhosts);

        string[] allowed = method.Allowed;
        if (addresses.Length == 0 || addresses.Any(ip => !Lmhosts.IsAddress(ip.ToString()) ||
            allowed.Length > 0 && !allowed.Contains(ip.ToString())))
            throw new IOException($"No usable answer or unexpected address for {name}: {string.Join(", ", addresses.AsEnumerable())}.");

        List<string> errors = [];
        List<Destination> verified = [];
        foreach (var address in addresses.Distinct().OrderByDescending(ip => ip.ToString() == preferredIp))
        {
            token.ThrowIfCancellationRequested();
            try
            {
                string route = Routes.Verify(method, address, localIndex);
                if (method.Kind == MethodKind.Direct)
                {
                    using var ping = new Ping();
                    var reply = await ping.SendPingAsync(address, TimeSpan.FromSeconds(2), cancellationToken: token);
                    if (reply.Status != IPStatus.Success) throw new IOException($"Ping failed ({reply.Status}).");
                }
                if (Routes.Verify(method, address, localIndex) != route) throw new IOException("Route changed.");
                var destination = new Destination(address.ToString(), route);
                if (host.UseLmhosts) return destination;
                verified.Add(destination);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                errors.Add($"IPv4 address   {address}{Environment.NewLine}Failure        {ex.Message}");
            }
        }
        if (errors.Count != 0) throw new IOException(string.Join(Environment.NewLine, errors));
        // Without a pin, Windows may choose any returned address.
        var first = verified[0];
        if (verified.Any(d => d.Route != first.Route)) throw new IOException("Answers use different routes.");
        return verified.Count == 1 ? first : first with { AdditionalIps = string.Join(",", verified.Skip(1).Select(d => d.Ip)) };
    }

    private static async Task StartTunnelAsync(string tunnel, CancellationToken token)
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            CreateNoWindow = true, UseShellExecute = false,
            ArgumentList = { "start", "WireGuardTunnel$" + tunnel }
        }) ?? throw new IOException("Could not start sc.exe.");
        await process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(10), token);
        if (process.ExitCode is not (0 or 1056)) throw new Win32Exception(process.ExitCode);
    }
}
