using System.IO;
using System.IO.Pipes;
using System.Security.Principal;

namespace WindowsCredSync;

internal static class LmhostsClient
{
    private static readonly SemaphoreSlim Gate = new(1);

    public static async Task<string?> SendAsync(string command, CancellationToken token, int addressCount = 0)
    {
        await Gate.WaitAsync(token);
        try
        {
            using var pipe = new NamedPipeClientStream(".", Lmhosts.PipeName, PipeAccessRights.ReadWrite,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
            await pipe.ConnectAsync(3000, token);
            if (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
                !owner.IsWellKnown(WellKnownSidType.LocalSystemSid))
                throw new UnauthorizedAccessException("Unexpected LMHOSTS service identity.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(20 + 2 * addressCount));
            await Lmhosts.SendAsync(pipe, command, timeout.Token);
            string response = await Lmhosts.ReceiveAsync(pipe, timeout.Token);
            await pipe.WriteAsync(new byte[] { 1 }, timeout.Token);
            if (response == "OK") return null;
            if (!Lmhosts.IsAddress(response)) throw new IOException(response);
            return response;
        }
        catch (Exception ex) when (ex is TimeoutException || ex is OperationCanceledException && !token.IsCancellationRequested)
        {
            throw new IOException("The Windows Cred Sync LMHOSTS service did not respond. Check the service or repair the installation.", ex);
        }
        finally { Gate.Release(); }
    }
}
