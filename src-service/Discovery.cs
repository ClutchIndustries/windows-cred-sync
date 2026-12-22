using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace WindowsCredSync;

internal static class Discovery
{
    // RFC 1002 NAME QUERY, file-server suffix <20>. Broadcast on each LAN independently.
    internal static async Task<(IPAddress Ip, int Index)> NetBiosAsync(string name, CancellationToken token)
    {
        var queries = from adapter in NetworkInterface.GetAllNetworkInterfaces()
                      where adapter.OperationalStatus == OperationalStatus.Up &&
                            adapter.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 &&
                            adapter.Supports(NetworkInterfaceComponent.IPv4) &&
                            !adapter.Name.Equals("CloudflareWARP", StringComparison.OrdinalIgnoreCase) &&
                            !adapter.Description.StartsWith("WireGuard", StringComparison.OrdinalIgnoreCase)
                      let properties = adapter.GetIPProperties()
                      from address in properties.UnicastAddresses
                      where address.Address.AddressFamily == AddressFamily.InterNetwork && address.PrefixLength is > 0 and < 31
                      select QueryAsync(name, address, properties.GetIPv4Properties().Index, token);
        var answers = (await Task.WhenAll(queries)).SelectMany(a => a).Distinct().ToArray();
        return answers.Length switch
        {
            1 => answers[0],
            0 => throw new IOException($"No local NetBIOS reply for {name}."),
            _ => throw new IOException($"Conflicting NetBIOS answers for {name}.")
        };
    }

    private static async Task<List<(IPAddress, int)>> QueryAsync(string name, UnicastIPAddressInformation local,
        int index, CancellationToken token)
    {
        List<(IPAddress, int)> answers = [];
        byte[] query = new byte[50];
        Random.Shared.NextBytes(query.AsSpan(0, 2));
        query[2] = 1;
        query[3] = 0x10;
        query[5] = 1;
        query[12] = 32;
        var bytes = Encoding.ASCII.GetBytes(name.ToUpperInvariant().PadRight(16));
        for (int i = 0; i < 16; i++)
        {
            query[13 + i * 2] = (byte)('A' + (bytes[i] >> 4));
            query[14 + i * 2] = (byte)('A' + (bytes[i] & 15));
        }
        query[47] = 32;
        query[49] = 1;
        var mask = local.IPv4Mask.GetAddressBytes();
        var broadcast = local.Address.GetAddressBytes();
        for (int i = 0; i < 4; i++) broadcast[i] |= (byte)~mask[i];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(1200);
        try
        {
            using var udp = new UdpClient(new IPEndPoint(local.Address, 0)) { EnableBroadcast = true };
            await udp.SendAsync(query, new IPEndPoint(new IPAddress(broadcast), 137), timeout.Token);
            while (answers.Count < 2)
            {
                var reply = await udp.ReceiveAsync(timeout.Token);
                var data = reply.Buffer;
                if (reply.RemoteEndPoint.Port != 137 || data.Length < 62 ||
                    !data.AsSpan(0, 2).SequenceEqual(query.AsSpan(0, 2)) ||
                    (data[2] & 0xfa) != 0x80 || (data[3] & 15) != 0 || data[7] != 1 ||
                    !data.AsSpan(12, 38).SequenceEqual(query.AsSpan(12)) ||
                    BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(54)) != 6) continue;
                var ip = new IPAddress(data.AsSpan(58, 4));
                if (ip.Equals(reply.RemoteEndPoint.Address) && !answers.Contains((ip, index)))
                    answers.Add((ip, index));
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        catch (SocketException) { } // Another adapter can still answer.
        return answers;
    }
}
