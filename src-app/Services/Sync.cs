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
    private readonly Dictionary<string, CredentialFailure> _saveFailures = [];

    internal static bool AuthenticationFailed(Exception ex) =>
        (ex is Win32Exception error ? error.NativeErrorCode : ex.HResult & 0xffff)
            is 86 or 1326 or 1327 or 1328 or 1329 or 1330 or 1331 or 1907 or 1909;

    // Explicit Apply and logon are the only refresh paths that write credentials.
    internal async Task RefreshAsync(Host host, UserCredentials credentials, CancellationToken token)
    {
        await _gate.WaitAsync(token);
        try
        {
            _saveFailures.Clear();
            foreach (var login in host.Logins)
            {
                try
                {
                    if (credentials.RefreshWindows(host, login) is { } failure) _saveFailures[login.Id] = failure;
                }
                catch (Exception ex) { _saveFailures[login.Id] = new(login.Uses, ex.Message); }
            }
        }
        finally { _gate.Release(); }
    }

    internal async Task<HostResult> CheckAsync(Host host, UserCredentials credentials, bool test, CancellationToken token)
    {
        await _gate.WaitAsync(token);
        try
        {
            var check = await LmhostsClient.CheckAsync(host, test, token);
            List<string> lines = [];
            if (!test)
                foreach (var entry in host.Logins)
                    if (_saveFailures.TryGetValue(entry.Id, out var failure)) lines.Add($"{entry.Name} · {failure.Message}");
            bool success = lines.Count == 0;
            HostResult Report() => new(check, success && check.Selected != null, lines.ToArray());
            if (check.Selected == null) return Report();
            await Routes.VerifyNameAsync(host, check.Selected, token);
            var login = host.SmbLogin;
            if (login == null || !test && host.Shares.Count == 0) return Report();
            if (!test && _saveFailures.TryGetValue(login.Id, out var failed) && failed.Uses.HasFlag(CredentialUse.SMB))
            {
                lines.Add($"Drives disabled. Choose Apply to retry saving {login.Name}.");
                return Report();
            }
            string key = login.Key(host.Name);
            if (credentials.Get(key) is not { } saved)
            {
                lines.Add(credentials.Decided(key) ? $"{login.Name} skipped." : $"Save {login.Name} in Credentials.");
                return Report();
            }
            if (!test && _rejected != null && _rejected.Username == saved.Username &&
                _rejected.ProtectedPassword.AsSpan().SequenceEqual(saved.ProtectedPassword))
            {
                success = false;
                lines.Add("Sign-in paused. Update it in Credentials or retry in Testing.");
                return Report();
            }

            try
            {
                token.ThrowIfCancellationRequested();
                if (test)
                {
                    var folders = WindowsNetwork.TestFolders(host, host.Name, saved, token);
                    _rejected = null;
                    lines.Add("Shared folder sign-in succeeded.");
                    foreach (var folder in folders)
                    {
                        success &= folder.Error == null;
                        lines.Add($"{folder.Drive}: {folder.Error ?? "Folder opened."}");
                    }
                }
                else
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
