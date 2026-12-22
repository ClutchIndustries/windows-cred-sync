using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace WindowsCredSync;

internal static class Probes
{
    internal static async Task<Destination> CheckAsync(Host host, ConnectionMethod method,
        bool allowStart, string? preferredIp, CancellationToken token)
    {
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
        else addresses = await NameLookup.ResolveAsync(host, name, token, host.UseHosts || host.UseLmhosts);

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
                if (host.RequireSmb || host.Shares.Count > 0) await TcpAsync(address, 445, "SMB", token);
                if (host.SqlInstance != "")
                {
                    int port = await InstancePortAsync(address, host.SqlInstance, token);
                    await TcpAsync(address, port, $"SQL {host.SqlInstance}", token);
                }
                if (host.SqlPort != "") await TcpAsync(address, int.Parse(host.SqlPort), "SQL", token);
                if (Routes.Verify(method, address, localIndex) != route) throw new IOException("Route changed.");
                var destination = new Destination(address.ToString(), route);
                if (host.UseHosts || host.UseLmhosts) return destination;
                verified.Add(destination);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                errors.Add($"{address} · {ex.Message}");
            }
        }
        if (errors.Count != 0) throw new IOException(string.Join(" / ", errors));
        // Without a pin, Windows may choose any returned address.
        var first = verified[0];
        if (verified.Any(d => d.Route != first.Route)) throw new IOException("Answers use different routes.");
        return verified.Count == 1 ? first : first with { AdditionalIps = string.Join(",", verified.Skip(1).Select(d => d.Ip)) };
    }

    private static async Task TcpAsync(IPAddress address, int port, string service, CancellationToken token)
    {
        using var client = new TcpClient();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(2500);
        try { await client.ConnectAsync(address, port, limit.Token); }
        catch (Exception ex) when (!token.IsCancellationRequested)
        {
            throw new IOException($"{service} TCP {port} failed. {ex.Message}", ex);
        }
    }

    private static async Task<int> InstancePortAsync(IPAddress address, string instance, CancellationToken token)
    {
        using var udp = new UdpClient();
        udp.Connect(address, 1434);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(token);
        limit.CancelAfter(2500);
        try
        {
            await udp.SendAsync(Encoding.ASCII.GetBytes($"\u0004{instance}\0"), limit.Token);
            return ParseInstance((await udp.ReceiveAsync(limit.Token)).Buffer, instance);
        }
        catch (Exception ex) when (!token.IsCancellationRequested)
        {
            throw new IOException($"SQL Browser UDP 1434 lookup for {instance} failed. {ex.Message}", ex);
        }
    }

    internal static int ParseInstance(byte[] data, string instance)
    {
        if (data.Length < 4 || data[0] != 5 || BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(1)) != data.Length - 3)
            throw new IOException("Invalid SQL Browser response.");
        var fields = Encoding.ASCII.GetString(data, 3, data.Length - 3).TrimEnd('\0', ';').Split(';');
        string? found = null, port = null;
        for (int i = 0; i + 1 < fields.Length; i += 2)
        {
            if (fields[i].Equals("InstanceName", StringComparison.OrdinalIgnoreCase)) found = fields[i + 1];
            if (fields[i].Equals("tcp", StringComparison.OrdinalIgnoreCase)) port = fields[i + 1];
        }
        if (!instance.Equals(found, StringComparison.OrdinalIgnoreCase) || !ushort.TryParse(port, out ushort number) || number == 0)
            throw new IOException("No matching TCP instance.");
        return number;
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
