using System.ComponentModel;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;

namespace WindowsCredSync;

internal static class NameLookup
{
    // Both candidate discovery and final name verification must honor the discovery policy.
    // Only candidate discovery should look past the app's own HOSTS entries.
    internal static Task<IPAddress[]> ResolveAsync(Host host, string name, CancellationToken token, bool ignoreOverrides = false)
    {
        var lookup = host.AllowNetBiosDiscovery && !ignoreOverrides
            ? Dns.GetHostAddressesAsync(name, token)
            : Task.Run(() => DnsAddresses(name, ignoreOverrides, host.AllowNetBiosDiscovery), token);
        return lookup.WaitAsync(TimeSpan.FromSeconds(5), token);
    }

    private static IPAddress[] DnsAddresses(string name, bool ignoreOverrides, bool allowDiscovery)
    {
        const int bypassCache = 8, noHostsFile = 64, noNetbt = 128, noMulticast = 0x800;
        int flags = bypassCache | noNetbt | (allowDiscovery ? 0 : noMulticast) | (ignoreOverrides ? noHostsFile : 0);
        List<IPAddress> addresses = [];
        Query(1);
        // An extra IPv6 answer would let Windows use an unverified destination.
        if (!ignoreOverrides) Query(28);
        return addresses.Distinct().ToArray();

        void Query(ushort type)
        {
            int error = DnsQuery_W(name, type, flags, 0, out var first, 0);
            if (type == 28 && error is 9003 or 9501) return; // Name or record absent.
            if (error != 0) throw new Win32Exception(error);
            try
            {
                for (var current = first; current != 0;)
                {
                    var record = Marshal.PtrToStructure<DnsRecord>(current);
                    if (record.Type == type && (record.Flags & 3) == 1)
                    {
                        if (type == 28) throw new IOException($"{name} also resolves to an unverified IPv6 address.");
                        addresses.Add(new IPAddress(record.Address));
                    }
                    current = record.Next;
                }
            }
            finally { DnsFree(first, 1); }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DnsRecord
    {
        public nint Next, Name;
        public ushort Type, Length;
        public uint Flags, Ttl, Reserved, Address;
    }

    [DllImport("dnsapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DnsQuery_W(string name, ushort type, int flags, nint extra, out nint records, nint reserved);
    [DllImport("dnsapi.dll")]
    private static extern void DnsFree(nint records, int type);
}
