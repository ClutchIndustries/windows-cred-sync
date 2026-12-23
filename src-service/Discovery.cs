using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace WindowsCredSync;

internal static class Discovery
{
    private sealed record LanResult(List<(IPAddress Ip, int Index)> Answers, string Detail);

    // Broadcast independently on each LAN. A pin or a cached lookup cannot prove local presence.
    internal static async Task<(IPAddress Ip, int Index)> NetBiosAsync(string name, CancellationToken token)
    {
        var queries = from adapter in NetworkInterface.GetAllNetworkInterfaces()
                      where adapter.OperationalStatus == OperationalStatus.Up &&
                            adapter.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211
                                or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT or NetworkInterfaceType.FastEthernetFx &&
                            adapter.Supports(NetworkInterfaceComponent.IPv4) &&
                            !adapter.Name.Equals("CloudflareWARP", StringComparison.OrdinalIgnoreCase) &&
                            !adapter.Description.StartsWith("WireGuard", StringComparison.OrdinalIgnoreCase)
                      let properties = adapter.GetIPProperties()
                      from address in properties.UnicastAddresses
                      where address.Address.AddressFamily == AddressFamily.InterNetwork && address.PrefixLength is > 0 and < 31
                      select QueryAsync(name, address, properties.GetIPv4Properties().Index, token);
        var results = await Task.WhenAll(queries);
        if (results.Length == 0) throw new IOException($"No active IPv4 Ethernet or Wi-Fi subnet for {name}.");
        var answers = results.SelectMany(r => r.Answers).Distinct().ToArray();
        return answers.Length switch
        {
            1 => answers[0],
            0 => throw new IOException($"No usable NetBIOS reply for {name} on UDP 137.{Environment.NewLine}" +
                string.Join(Environment.NewLine, results.Select(r => r.Detail))),
            _ => throw new IOException($"Conflicting NetBIOS answers for {name}.{Environment.NewLine}" +
                string.Join(Environment.NewLine, answers.Select(a => $"{a.Ip} (#{a.Index})")))
        };
    }

    internal static byte[] NameQuery(string name, byte suffix)
    {
        byte[] query = new byte[50];
        RandomNumberGenerator.Fill(query.AsSpan(0, 2));
        query[2] = 1;
        query[3] = 0x10;
        query[5] = 1;
        query[12] = 32;
        var bytes = Encoding.ASCII.GetBytes(name.ToUpperInvariant().PadRight(16));
        bytes[15] = suffix;
        for (int i = 0; i < 16; i++)
        {
            query[13 + i * 2] = (byte)('A' + (bytes[i] >> 4));
            query[14 + i * 2] = (byte)('A' + (bytes[i] & 15));
        }
        query[47] = 32;
        query[49] = 1;
        return query;
    }

    // RFC 1002 §4.2.13. A multihomed owner can list several addresses. Only trust the sender's own entry.
    internal static bool IsAnswer(ReadOnlySpan<byte> data, ReadOnlySpan<byte> query, IPEndPoint sender)
    {
        if (sender.Port != 137 || data.Length < 62 || !data[..2].SequenceEqual(query[..2]) ||
            (data[2] & 0xfa) != 0x80 || (data[3] & 15) != 0 ||
            BinaryPrimitives.ReadUInt32BigEndian(data[4..]) != 1 || // Zero questions, one answer.
            !data.Slice(12, 38).SequenceEqual(query[12..])) return false;

        int length = BinaryPrimitives.ReadUInt16BigEndian(data[54..]);
        if (length % 6 != 0 || length > data.Length - 56) return false;
        var address = sender.Address.GetAddressBytes();
        bool matched = false;
        for (int offset = 56; offset < 56 + length; offset += 6)
        {
            // A <00> group (workgroup or domain) is not a computer.
            if ((data[offset] & 0x80) != 0) return false;
            if (data.Slice(offset + 2, 4).SequenceEqual(address)) matched = true;
        }
        return matched;
    }

    private static async Task<LanResult> QueryAsync(string name, UnicastIPAddressInformation local,
        int index, CancellationToken token)
    {
        List<(IPAddress, int)> answers = [];
        var server = NameQuery(name, 0x20);
        var computer = NameQuery(name, 0x00);
        var mask = local.IPv4Mask.GetAddressBytes();
        var broadcast = local.Address.GetAddressBytes();
        for (int i = 0; i < 4; i++) broadcast[i] |= (byte)~mask[i];
        var destination = new IPEndPoint(new IPAddress(broadcast), 137);
        int rejected = 0;
        try
        {
            using var udp = new UdpClient(new IPEndPoint(local.Address, 0)) { EnableBroadcast = true };
            // Retry a missed broadcast within the same conflict-detection window.
            for (int attempt = 0; attempt < 2 && answers.Count < 2; attempt++)
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(600);
                try
                {
                    if (answers.Count == 0)
                    {
                        await udp.SendAsync(server, destination, timeout.Token);
                        await udp.SendAsync(computer, destination, timeout.Token);
                    }
                    while (answers.Count < 2)
                    {
                        var reply = await udp.ReceiveAsync(timeout.Token);
                        var sender = reply.RemoteEndPoint;
                        if (!IsAnswer(reply.Buffer, server, sender) && !IsAnswer(reply.Buffer, computer, sender))
                        {
                            rejected++;
                            continue;
                        }
                        if (!answers.Contains((sender.Address, index))) answers.Add((sender.Address, index));
                    }
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            }
        }
        catch (SocketException ex) { return new(answers, Detail(ex.SocketErrorCode.ToString())); }
        return new(answers, Detail(rejected == 0 ? "No response" : $"{rejected} rejected"));

        string Detail(string outcome) =>
            $"Local IPv4   {local.Address}{Environment.NewLine}Response     {outcome}";
    }
}
