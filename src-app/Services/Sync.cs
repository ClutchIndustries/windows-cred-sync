using System.Collections.Concurrent;
using System.ComponentModel;

namespace WindowsCredSync;

internal record HostResult(CheckResult Check, bool Success, string[] Messages, bool CheckingDrives = false)
{
    internal bool Available => Check.Selected != null;
}

internal sealed class Sync
{
    private static readonly ConcurrentDictionary<string, Sync> Hosts = new(StringComparer.OrdinalIgnoreCase);
    internal static Sync For(Host host) => Hosts.GetOrAdd(host.Name, _ => new());
    // A slow Windows sign-in or drive call must not block fresh discovery for this host.
    private readonly SemaphoreSlim _signInGate = new(1);
    private volatile ConnectionAttempt? _activeSignIn;
    private readonly ConcurrentDictionary<string, DriveReport> _lastMapping = new();
    private readonly ConcurrentDictionary<string, DriveReport> _lastFailure = new();
    private UserCredential? _rejected;
    private CredentialFailure? _saveFailure;
    private Login? _refreshedLogin;

    internal static bool AuthenticationFailed(Exception ex) =>
        (ex is Win32Exception error ? error.NativeErrorCode : ex.HResult & 0xffff)
            is 86 or 1326 or 1327 or 1328 or 1329 or 1330 or 1331 or 1907 or 1909;

    private async Task EnterSignInAsync(ConnectionAttempt attempt, CancellationToken token)
    {
        attempt.Stage = "waiting for a previous sign-in or drive operation";
        if (!await _signInGate.WaitAsync(TimeSpan.FromSeconds(5), token))
            throw new TimeoutException($"Timed out after 5 seconds waiting for Windows to finish {_activeSignIn?.Stage ?? "the previous operation"}.");
        _activeSignIn = attempt;
    }

    private void ExitSignIn()
    {
        _activeSignIn = null;
        _signInGate.Release();
    }

    // Explicit Apply and logon are the only refresh paths that write credentials.
    internal async Task RefreshAsync(Host host, UserCredentials credentials, CancellationToken token)
    {
        var attempt = new ConnectionAttempt();
        _refreshedLogin = host.Credential;
        try
        {
            _saveFailure = await attempt.RunAsync(async cancellation =>
            {
                await EnterSignInAsync(attempt, cancellation);
                try
                {
                    cancellation.ThrowIfCancellationRequested();
                    attempt.Stage = $"updating sign-ins for {host.Name}";
                    return credentials.RefreshWindows(host);
                }
                finally { ExitSignIn(); }
            }, token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _saveFailure = new(host.Credential.Uses, ex.Message);
        }
    }

    private static async Task<CheckResult> ProbeAsync(Host host, bool test, ConnectionAttempt attempt, CancellationToken token)
    {
        attempt.Stage = "waiting for the LMHOSTS service";
        var check = await LmhostsClient.CheckAsync(host, test, token);
        attempt.Check = check;
        if (check.Selected != null)
        {
            attempt.Stage = $"verifying the destination for {check.Selected.Method.Label}";
            if (check.Selected.IsFixedPin(host))
            {
                if (test && check.ManagedEntry != check.Selected.Destination.Ip)
                    throw new System.IO.IOException($"Expected the LMHOSTS entry for {host.Name} to be {check.Selected.Destination.Ip}.");
            }
            else await Routes.VerifyDestinationAsync(host, check.Selected, token);
            attempt.Verified = true;
        }
        return check;
    }

    internal async Task<HostTest> TestAsync(Host host, UserCredentials credentials, CancellationToken token)
    {
        var attempt = new ConnectionAttempt();
        HostTest result;
        try { result = await attempt.RunAsync(t => TestCoreAsync(host, credentials, attempt, t), token); }
        catch (Exception ex) when (ex is not OperationCanceledException || !token.IsCancellationRequested)
        {
            result = attempt.FailedTest(host, ex);
        }
        string key = host.CredentialKey;
        return result with
        {
            Drives = DriveHistory(host).ToArray(),
            Port = attempt.Port,
            ElapsedMs = attempt.ElapsedMs,
            SignInMs = attempt.SignInMs,
            SavedSmb = !host.Credential.Smb ? null : credentials.Get(key) != null ? "Saved" :
                credentials.Decided(key) ? "Skipped" : "Missing"
        };
    }

    private IEnumerable<DriveReport> DriveHistory(Host host)
    {
        var active = _activeSignIn;
        var pending = active?.Drive?.Snapshot(active.Stage, "In progress");
        foreach (var share in host.Shares)
        {
            string path = share.Remote(host.Name);
            _lastMapping.TryGetValue(share.Drive, out var last);
            if (_lastFailure.TryGetValue(share.Drive, out var failure) && failure.Path == path && failure != last)
                yield return failure with { Outcome = "Earlier failure" };
            if (last?.Path == path) yield return last;
            if (pending?.Drive == share.Drive && pending.Path == path && pending.Started != last?.Started)
                yield return pending;
        }
    }

    private async Task<HostTest> TestCoreAsync(Host host, UserCredentials credentials, ConnectionAttempt attempt,
        CancellationToken token)
    {
        var check = await ProbeAsync(host, true, attempt, token);
        if (check.Selected == null) return new(host, check);
        if (!host.Credential.Smb) return new(host, check, true, "Not configured");
        if (check.Selected.Method.Kind == MethodKind.NetBios)
            await attempt.TestPortAsync(check.Selected.Destination.Ip, token);
        if (check.Selected != check.LastLive?.Selected)
            return new(host, check, true, "Not tested. Refresh connections before testing sign-in.");
        string key = host.CredentialKey;
        if (credentials.Get(key) is not { } saved)
            return new(host, check, true, credentials.Decided(key) ? "Skipped by user" : "No saved credential");

        await EnterSignInAsync(attempt, token);
        try
        {
            if (check.Selected.IsFixedPin(host))
            {
                attempt.Stage = "verifying the name and route before SMB sign-in";
                await Routes.VerifyDestinationAsync(host, check.Selected, token);
            }
            attempt.Smb = "Incomplete";
            attempt.Stage = "testing SMB sign-in";
            WindowsNetwork.TestFolders(host, host.Name, saved, attempt, token);
            token.ThrowIfCancellationRequested();
            _rejected = null;
            return new(host, check, true, "Passed", attempt.Folders.ToArray());
        }
        catch (Exception ex) when (AuthenticationFailed(ex))
        {
            _rejected = saved;
            attempt.Smb = "Rejected. Automatic sign-in paused.";
            return attempt.FailedTest(host, ex);
        }
        finally { ExitSignIn(); }
    }

    internal async Task<HostResult> CheckAsync(Host host, IProgress<CheckResult> progress, CancellationToken token)
    {
        var attempt = new ConnectionAttempt();
        var failure = _refreshedLogin == host.Credential ? _saveFailure : null;
        try { return await attempt.RunAsync(t => CheckCoreAsync(host, attempt, progress, failure, t), token); }
        catch (Exception ex) when (ex is not OperationCanceledException && attempt.Verified)
        {
            return new(attempt.Check!, false, [ex.Message]);
        }
    }

    private async Task<HostResult> CheckCoreAsync(Host host, ConnectionAttempt attempt, IProgress<CheckResult> progress,
        CredentialFailure? failure, CancellationToken token)
    {
        var check = await ProbeAsync(host, false, attempt, token);
        List<string> lines = [];
        if (failure != null) lines.Add($"{host.CredentialName} - {failure.Message}");
        bool success = lines.Count == 0;
        HostResult Report() => new(check, success && check.Selected != null, lines.ToArray());
        if (check.Selected == null || !host.Credential.Smb || host.Shares.Count == 0) return Report();
        if (failure?.Uses.HasFlag(CredentialUse.SMB) == true)
        {
            lines.Add($"Drives disabled. Choose Apply to retry saving {host.CredentialName}.");
            return Report();
        }
        progress.Report(check);
        await EnterSignInAsync(attempt, token);
        try
        {
            string key = host.CredentialKey;
            attempt.Stage = "reading saved credentials";
            var credentials = UserCredentials.Read();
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
                    string path = share.Remote(host.Name);
                    attempt.Drive = new(share.Drive, path, check.Selected.Destination.Ip, DateTimeOffset.Now);
                    try
                    {
                        await WindowsNetwork.EnsureMappedAsync(host, check.Selected, share, saved.ForServer(host.Name), attempt, token);
                        _lastMapping[share.Drive] = attempt.Drive.Snapshot(attempt.Stage, "Connected");
                        connected++;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        // A native call can return a useful Windows error after the UI deadline.
                        var failureReport = attempt.Drive.Snapshot(attempt.Stage, "Failed", ex);
                        _lastMapping[share.Drive] = _lastFailure[share.Drive] = failureReport;
                        if (AuthenticationFailed(ex)) throw;
                        success = false;
                        if (ex is Win32Exception error)
                            lines.Add($"{path} - {attempt.Stage} failed (Windows error {error.NativeErrorCode}). {error.Message}");
                        else lines.Add($"{share.Drive}: {ex.Message}");
                    }
                    finally { attempt.Drive = null; }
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
        finally { ExitSignIn(); }
    }
}
