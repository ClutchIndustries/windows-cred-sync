using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace WindowsCredSync;

internal static class Lmhosts
{
    internal const string ServiceName = "WindowsCredSyncLmhosts";
    internal const string PipeName = "ClutchIndustries.WindowsCredSync.Lmhosts";

    internal static bool IsAddress(string text) =>
        IPAddress.TryParse(text, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork &&
        ip.ToString() == text && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.Broadcast);

    internal static async Task<string?> FirstRespondingAsync(IEnumerable<PinnedAddress> addresses, Func<string, Task<bool>> responds)
    {
        foreach (var address in addresses)
            if (await responds(address.Ip)) return address.Ip;
        return null;
    }

    internal static Task<string?> SelectPinAsync(HostEndpoint endpoint, CancellationToken token, Action<string>? log = null) =>
        FirstRespondingAsync(endpoint.Addresses, async ip =>
        {
            using var ping = new Ping();
            try
            {
                var reply = await ping.SendPingAsync(IPAddress.Parse(ip), TimeSpan.FromSeconds(2), cancellationToken: token);
                log?.Invoke($"Ping {ip} · {reply.Status}" + (reply.Status == IPStatus.Success ? $" in {reply.RoundtripTime} ms" : ""));
                return reply.Status == IPStatus.Success;
            }
            catch (PingException ex)
            {
                log?.Invoke($"Ping {ip} · {ex.GetBaseException().Message}");
                return false;
            }
        });

    // The protocol carries only a short command or result, never credentials or file paths.
    internal static async Task SendAsync(Stream stream, string text, CancellationToken token)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        await stream.WriteAsync(new byte[] { checked((byte)bytes.Length) }, token);
        await stream.WriteAsync(bytes, token);
    }

    internal static async Task<string> ReceiveAsync(Stream stream, CancellationToken token)
    {
        byte[] size = new byte[1];
        await stream.ReadExactlyAsync(size, token);
        var bytes = new byte[size[0]];
        await stream.ReadExactlyAsync(bytes, token);
        return Encoding.UTF8.GetString(bytes);
    }
}
