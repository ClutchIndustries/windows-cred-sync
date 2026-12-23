using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace WindowsCredSync;

internal sealed class ConnectionAttempt
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    // The caller can report completed discovery while Windows is blocked in a native SMB call.
    internal volatile string Stage = "starting the connection check";
    internal volatile CheckResult? Check;
    internal volatile bool Verified;
    internal volatile string Smb = "Not tested";
    internal long? SignInMs { get; set; }
    internal readonly ConcurrentQueue<FolderTest> Folders = new();
    internal volatile PortTest? Port;
    internal volatile DriveReport? Drive = null;
    private readonly Stopwatch _elapsed = Stopwatch.StartNew();
    internal long ElapsedMs => _elapsed.ElapsedMilliseconds;

    internal HostTest FailedTest(Host host, Exception error) =>
        new(host, Check, Verified, Smb, Folders.ToArray(), error.Message)
        {
            FailedOperation = Stage,
            WindowsError = (error as Win32Exception)?.NativeErrorCode
        };

    // Testing only. No name lookup, authentication, or influence on method selection.
    internal async Task TestPortAsync(string ip, CancellationToken token)
    {
        Stage = "testing TCP port 445 on the discovered IPv4 address";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromMilliseconds(2500));
        long start = ElapsedMs;
        try
        {
            using var client = new TcpClient(AddressFamily.InterNetwork);
            await client.ConnectAsync(IPAddress.Parse(ip), 445, timeout.Token);
            Port = new(ip, "Connected", ElapsedMs - start);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            Port = new(ip, "Timed out", ElapsedMs - start);
        }
        catch (SocketException ex)
        {
            Port = new(ip, ex.SocketErrorCode.ToString(), ElapsedMs - start, ex.NativeErrorCode);
        }
    }

    internal async Task<T> RunAsync<T>(Func<CancellationToken, Task<T>> work, CancellationToken token,
        TimeSpan? limit = null)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        var duration = limit ?? Limit;
        deadline.CancelAfter(duration);
        var cancellation = deadline.Token;
        try
        {
            // Cancel cooperative work and bound the wait even if a synchronous call cannot stop yet.
            return await Task.Run(() => work(cancellation), cancellation).WaitAsync(cancellation);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested && !token.IsCancellationRequested)
        {
            throw new TimeoutException($"Timed out after {duration.TotalSeconds:g} seconds while {Stage}.");
        }
    }
}
