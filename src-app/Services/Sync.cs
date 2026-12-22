namespace WindowsCredSync;

internal record SyncResult(bool Success, string Summary, string Details, bool DrivesChanged);

internal static class Sync
{
    public static async Task<SyncResult> ApplyAsync(Settings settings, UserCredentials credentials, IProgress<string> progress, CancellationToken token)
    {
        var prune = LmhostsClient.SendAsync("PRUNE", token);
        var results = await Task.WhenAll(settings.Hosts.Select(host =>
            Task.Run(() => ApplyHostAsync(host, credentials, prune, progress, token), token)));

        int mapped = results.Sum(r => r.Mapped);
        bool success = results.All(r => r.Success);
        var summary = !success ? "Some connections need attention. Open settings for details." :
            mapped switch { 0 => "Ready", 1 => "1 drive connected", _ => $"{mapped} drives connected" };
        return new(success, summary, string.Join(Environment.NewLine, results.Select(r => r.Details)),
            results.Any(r => r.Changed));
    }

    private static async Task<(bool Success, int Mapped, bool Changed, string Details)> ApplyHostAsync(
        Host host, UserCredentials credentials, Task prune, IProgress<string> progress, CancellationToken token)
    {
        List<string> errors = [];
        int saved = 0, mapped = 0;
        bool changed = false;
        UserCredential? smb = null;
        List<string> skipped = [];
        foreach (var login in host.Logins)
        {
            token.ThrowIfCancellationRequested();
            progress.Report($"{host.Name} · Updating your sign-in for {login.Label}");
            try
            {
                var value = credentials.RefreshWindows(host, login);
                if (value == null)
                {
                    skipped.Add(login.Label);
                    continue;
                }
                if (login.Service == Service.SMB) smb = value;
                saved++;
            }
            catch (Exception ex)
            {
                errors.Add($"{login.Label} · {ex.Message}");
            }
        }

        // Local credential writes must work offline. Only use a verified name for network operations.
        string? name = null;
        try
        {
            await prune;
            name = await Prerequisites.WaitAsync(host, progress, token);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            errors.Add($"Connection check failed. {ex.Message}");
        }
        if (name != null && smb != null)
        {
            foreach (var share in host.Shares)
            {
                token.ThrowIfCancellationRequested();
                progress.Report($"{name} · Connecting drive {share.Drive}:");
                try
                {
                    if (WindowsNetwork.EnsureMapped(host, name, share, smb)) changed = true;
                    mapped++;
                }
                catch (Exception ex) { errors.Add($"{share.Drive}: {ex.Message}"); }
            }
        }
        var details = $"{name ?? host.Name} · {saved}/{host.Logins.Count} sign-ins saved · {mapped}/{host.Shares.Count} drives connected";
        if (skipped.Count > 0) details += $" · Skipped {string.Join(", ", skipped)}";
        if (smb == null && host.Shares.Count > 0) details += " · Save a sign-in for shared folders to connect these drives.";
        foreach (var error in errors) details += $"\n    {error}";
        return (errors.Count == 0, mapped, changed, details);
    }
}
