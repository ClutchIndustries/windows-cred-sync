using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;

namespace WindowsCredSync;

internal static class Routes
{
    internal static bool Matches(NetworkInterface adapter, ConnectionMethod method) =>
        adapter.OperationalStatus == OperationalStatus.Up && method.Kind switch
        {
            MethodKind.Warp => adapter.Name.Equals("CloudflareWARP", StringComparison.OrdinalIgnoreCase),
            MethodKind.WireGuard => adapter.Name.Equals(method.Tunnel, StringComparison.OrdinalIgnoreCase) &&
                adapter.Description.StartsWith("WireGuard", StringComparison.OrdinalIgnoreCase),
            _ => true
        };

    internal static string Verify(ConnectionMethod method, IPAddress address, int? localIndex = null)
    {
        uint ip = BitConverter.ToUInt32(address.GetAddressBytes());
        int error = GetBestInterface(ip, out int index);
        if (error != 0) throw new Win32Exception(error);
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
            n.Supports(NetworkInterfaceComponent.IPv4) && n.GetIPProperties().GetIPv4Properties().Index == index)
            ?? throw new IOException($"No interface for {address}.");
        if (!Matches(adapter, method) || localIndex != null && localIndex != index)
            throw new IOException($"Windows routes {address} through {adapter.Name} instead.");
        if (IsAmbiguous(ReadTable(), ip, index))
            throw new IOException($"Ambiguous route to {address}.");
        return $"{adapter.Name} (#{index})";
    }

    // GetIpForwardTable exposes the combined route and interface metric for IPv4.
    internal static bool IsAmbiguous(IEnumerable<Row> table, uint ip, int index)
    {
        var best = table.Where(r => r.Type != 2 && (ip & r.Mask) == r.Dest)
            .GroupBy(r => (Prefix: BitOperations.PopCount(r.Mask), r.Metric))
            .OrderByDescending(g => g.Key.Prefix).ThenBy(g => g.Key.Metric).FirstOrDefault();
        return best == null || best.Any(row => row.Index != index);
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Row
    {
        public uint Dest, Mask, Policy, NextHop;
        public int Index, Type;
        public uint Protocol, Age, NextHopAs, Metric, Metric2, Metric3, Metric4, Metric5;
    }

    private static Row[] ReadTable()
    {
        int size = 0;
        int error = GetIpForwardTable(null, ref size, false);
        if (error != 122) throw new Win32Exception(error);
        var buffer = new byte[size];
        error = GetIpForwardTable(buffer, ref size, false);
        if (error != 0) throw new Win32Exception(error);
        return MemoryMarshal.Cast<byte, Row>(buffer.AsSpan(4))[..BitConverter.ToInt32(buffer)].ToArray();
    }

    internal static async Task VerifyDestinationAsync(Host host, Selection selected, CancellationToken token,
        bool afterWrite = false, string? alias = null)
    {
        string name = alias ?? host.Name;
        var expected = selected.Method.Kind == MethodKind.NetBios ? null : selected.Destination.Addresses.ToHashSet();
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                var addresses = await DestinationAddressesAsync(host, selected, name, token);
                if (expected == null || expected.SetEquals(addresses.Select(ip => ip.ToString())))
                {
                    foreach (var ip in addresses)
                    {
                        // Fixed IP has no discovery route. Still require a clear route before SMB access.
                        string route = Verify(selected.Method, ip);
                        if (selected.Method.Kind != MethodKind.FixedIp && route != selected.Destination.Route)
                            throw new IOException($"Route to {name} changed during verification.");
                    }
                    return;
                }
                if (!afterWrite || attempt == 3)
                    throw new IOException($"Expected {name} to resolve to {string.Join(", ", expected)}. Windows returned {string.Join(", ", addresses.AsEnumerable())}.");
            }
            catch (Win32Exception) when (afterWrite && attempt < 3) { }
            // Allow time for the NetBIOS cache reload to become visible.
            await Task.Delay(200 << attempt, token);
        }
    }

    internal static Task<IPAddress[]> DestinationAddressesAsync(Host host, Selection selected,
        string name, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (selected.Method.Kind != MethodKind.NetBios)
            return NameLookup.ResolveAsync(host, name, token);

        // The broadcast reply supplies the pin. Windows may still have the previous DHCP address.
        if (!name.Equals(host.Name, StringComparison.OrdinalIgnoreCase) &&
            !name.Equals(selected.Method.Lookup(host.Name), StringComparison.OrdinalIgnoreCase))
            throw new IOException($"{name} is not the selected NetBIOS name for {host.Name}.");
        return Task.FromResult<IPAddress[]>([IPAddress.Parse(selected.Destination.Ip)]);
    }

    [DllImport("iphlpapi.dll")]
    private static extern int GetBestInterface(uint address, out int index);
    [DllImport("iphlpapi.dll")]
    private static extern int GetIpForwardTable([Out] byte[]? table, ref int size, bool order);
}

internal sealed class RouteWatch : IDisposable
{
    private delegate void Callback(nint context, nint row, int change);
    private readonly Callback _callback;
    private readonly nint _handle;

    internal RouteWatch(Action changed)
    {
        _callback = (_, _, _) => changed();
        if (NotifyRouteChange2((ushort)AddressFamily.InterNetwork, _callback, 0, false, out _handle) != 0)
            _handle = 0; // Address events and periodic checks remain available.
    }

    public void Dispose()
    {
        if (_handle != 0) CancelMibChangeNotify2(_handle);
        GC.KeepAlive(_callback);
    }

    [DllImport("iphlpapi.dll")]
    private static extern int NotifyRouteChange2(ushort family, Callback callback, nint context,
        [MarshalAs(UnmanagedType.U1)] bool initial, out nint handle);
    [DllImport("iphlpapi.dll")]
    private static extern int CancelMibChangeNotify2(nint handle);
}
