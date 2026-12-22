using System.IO;
using System.Net;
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

    // Commands identify machine policy. No client-supplied address, credentials or file paths.
    internal static async Task SendAsync(Stream stream, string text, CancellationToken token)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        await stream.WriteAsync(BitConverter.GetBytes(bytes.Length), token);
        await stream.WriteAsync(bytes, token);
    }

    internal static async Task<string> ReceiveAsync(Stream stream, CancellationToken token, int max = 1024)
    {
        byte[] size = new byte[4];
        await stream.ReadExactlyAsync(size, token);
        int length = BitConverter.ToInt32(size);
        if (length < 1 || length > max) throw new IOException("Invalid service message length.");
        var bytes = new byte[length];
        await stream.ReadExactlyAsync(bytes, token);
        return Encoding.UTF8.GetString(bytes);
    }
}
