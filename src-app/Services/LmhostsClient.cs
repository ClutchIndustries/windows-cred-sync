using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;

namespace WindowsCredSync;

internal static class LmhostsClient
{
    internal static async Task<CheckResult> CheckAsync(Host host, bool test, CancellationToken token)
    {
        string response = await SendAsync($"{(test ? "TEST" : "CHECK")} {host.Name} {host.Revision}", token);
        return JsonSerializer.Deserialize<CheckResult>(response) ?? throw new IOException("Invalid connection report.");
    }

    public static async Task<string> SendAsync(string command, CancellationToken token)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", Lmhosts.PipeName, PipeAccessRights.ReadWrite,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
            await pipe.ConnectAsync(3000, token);
            if (pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
                !owner.IsWellKnown(WellKnownSidType.LocalSystemSid))
                throw new UnauthorizedAccessException("Unexpected LMHOSTS service identity.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromMinutes(2));
            await Lmhosts.SendAsync(pipe, command, timeout.Token);
            string response = await Lmhosts.ReceiveAsync(pipe, timeout.Token, 1024 * 1024);
            await pipe.WriteAsync(new byte[] { 1 }, timeout.Token);
            if (response.StartsWith("ERROR ")) throw new IOException(response[6..]);
            return response;
        }
        catch (Exception ex) when (ex is TimeoutException || ex is OperationCanceledException && !token.IsCancellationRequested)
        {
            throw new IOException("The Windows Cred Sync LMHOSTS service did not respond. Check the service or repair the installation.", ex);
        }
    }
}
