using System.Collections.Concurrent;
using System.ComponentModel;

namespace WindowsCredSync;

internal record HostResult(CheckResult Check, bool Success, string[] Messages)
{
    internal bool Available => Check.Selected != null;
}

internal sealed class Sync
{
    private static readonly ConcurrentDictionary<string, Sync> Hosts = new(StringComparer.OrdinalIgnoreCase);
    internal static Sync For(Host host) => Hosts.GetOrAdd(host.Name, _ => new());
    private readonly SemaphoreSlim _gate = new(1);
    private UserCredential? _rejected;
    private CredentialFailure? _saveFailure;
    private Login? _refreshedLogin;

    internal static bool AuthenticationFailed(Exception ex) =>
        (ex is Win32Exception error ? error.NativeErrorCode : ex.HResult & 0xffff)
            is 86 or 1326 or 1327 or 1328 or 1329 or 1330 or 1331 or 1907 or 1909;

    // Explicit Apply and logon are the only refresh paths that write credentials.
    internal async Task RefreshAsync(Host host, UserCredentials credentials, CancellationToken token)
    {
        await _gate.WaitAsync(token);
        try
        {
            _refreshedLogin = host.Credential;
            _saveFailure = credentials.RefreshWindows(host);
        }
        catch (Exception ex) { _saveFailure = new(host.Credential.Uses, ex.Message); }
        finally { _gate.Release(); }
    }

    internal async Task<HostTest> TestAsync(Host host, UserCredentials credentials, CancellationToken token)
    {
        await _gate.WaitAsync(token);
        CheckResult? check = null;
        bool verified = false;
        try
        {
            check = await LmhostsClient.CheckAsync(host, true, token);
            if (check.Selected == null) return new(host, check);
            await Routes.VerifyDestinationAsync(host, check.Selected, token);
            verified = true;
            if (!host.Credential.Smb) return new(host, check, verified, "Not configured");
            if (check.Selected != check.LastLive?.Selected)
                return new(host, check, verified, "Not tested. Refresh connections before testing sign-in.");
            string key = host.CredentialKey;
            if (credentials.Get(key) is not { } saved)
                return new(host, check, verified, credentials.Decided(key) ? "Skipped by user" : "No saved credential");

            try
            {
                var folders = WindowsNetwork.TestFolders(host, host.Name, saved, token);
                _rejected = null;
                return new(host, check, verified, "Passed", folders);
            }
            catch (Exception ex) when (AuthenticationFailed(ex))
            {
                _rejected = saved;
                return new(host, check, verified, "Rejected. Automatic sign-in paused.", Error: ex.Message);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !token.IsCancellationRequested)
        {
            return new(host, check, verified, verified ? "Failed" : "Not tested", Error: ex.Message);
        }
        finally { _gate.Release(); }
    }

    internal async Task<HostResult> CheckAsync(Host host, UserCredentials credentials, CancellationToken token)
    {
        await _gate.WaitAsync(token);
        try
        {
            var check = await LmhostsClient.CheckAsync(host, false, token);
            List<string> lines = [];
            var failure = _refreshedLogin == host.Credential ? _saveFailure : null;
            if (failure != null) lines.Add($"{host.CredentialName} - {failure.Message}");
            bool success = lines.Count == 0;
            HostResult Report() => new(check, success && check.Selected != null, lines.ToArray());
            if (check.Selected == null) return Report();
            await Routes.VerifyDestinationAsync(host, check.Selected, token);
            if (!host.Credential.Smb || host.Shares.Count == 0) return Report();
            if (failure?.Uses.HasFlag(CredentialUse.SMB) == true)
            {
                lines.Add($"Drives disabled. Choose Apply to retry saving {host.CredentialName}.");
                return Report();
            }
            string key = host.CredentialKey;
            if (credentials.Get(key) is not { } saved)
            {
                lines.Add(credentials.Decided(key) ? $"{host.CredentialName} skipped." : $"Save {host.CredentialName}.");
                return Report();
            }
            if (_rejected != null && _rejected.Username == saved.Username &&
                _rejected.ProtectedPassword.AsSpan().SequenceEqual(saved.ProtectedPassword))
            {
                success = false;
                lines.Add("Sign-in paused. Update it in Credentials or retry in Testing.");
                return Report();
            }

            try
            {
                int connected = 0;
                foreach (var share in host.Shares)
                {
                    token.ThrowIfCancellationRequested();
                    try
                    {
                        await WindowsNetwork.EnsureMappedAsync(host, check.Selected, share, saved.ForServer(host.Name), token);
                        connected++;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException && !AuthenticationFailed(ex))
                    {
                        success = false;
                        lines.Add($"{share.Drive}: {ex.Message}");
                    }
                }
                lines.Add($"{connected}/{host.Shares.Count} drives connected");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                success = false;
                if (AuthenticationFailed(ex))
                {
                    _rejected = saved;
                    lines.Add("Sign-in failed. Automatic login paused until you change it or test again.");
                }
                lines.Add(ex.Message);
            }
            return Report();
        }
        finally { _gate.Release(); }
    }
}
