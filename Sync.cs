namespace WindowsCredSync;

internal record SyncResult(bool Success, string Summary, string Details);

internal static class Sync
{
    public static async Task<SyncResult> ApplyAsync(Settings settings, UserCredentials credentials, IProgress<string> progress, CancellationToken token)
    {
        var results = await Task.WhenAll(settings.Hosts.Select(host =>
            Task.Run(() => ApplyHostAsync(host, credentials, progress, token), token)));

        List<string> details = results.Select(r => r.Details).ToList();
        int mapped = results.Sum(r => r.Mapped);
        bool success = results.All(r => r.Success);
        if (mapped > 0)
        {
            progress.Report("Restarting Windows Explorer…");
            try { await Explorer.RestartAsync(); }
            catch (Exception ex)
            {
                success = false;
                details.Add($"Explorer restart failed. {ex.Message}");
            }
        }
        var summary = success ? $"Ready · {results.Length} hosts · {mapped} drives" : "Action needed · Open Settings for details";
        return new(success, summary, string.Join(Environment.NewLine, details));
    }

    private static async Task<(bool Success, int Mapped, string Details)> ApplyHostAsync(
        Host host, UserCredentials credentials, IProgress<string> progress, CancellationToken token)
    {
        string name;
        try { name = await Prerequisites.WaitAsync(host, progress, token); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, 0, $"{host.Name} · Skipped. {ex.Message}");
        }
        return ApplyVerifiedHost(host, name, credentials, progress, token);
    }

    internal static (bool Success, int Mapped, string Details) ApplyVerifiedHost(
        Host host, string name, UserCredentials credentials, IProgress<string> progress, CancellationToken token)
    {
        List<string> errors = [];
        int saved = 0, mapped = 0;
        UserCredential? smb = null;
        List<string> skipped = [];
        foreach (var login in host.Logins)
        {
            token.ThrowIfCancellationRequested();
            var value = credentials.Get(login.Key(host.Name));
            if (value == null)
            {
                skipped.Add(login.Service.ToString());
                continue;
            }
            progress.Report($"{name} · Saving {login.Service} credentials");
            try
            {
                WindowsNetwork.SaveCredential(name, login, value);
                if (login.Service == Service.SMB) smb = value;
                saved++;
            }
            catch (Exception ex)
            {
                errors.Add($"{login.Service} ({login.Address(name)}) · {ex.Message}");
            }
        }
        if (smb != null)
        {
            foreach (var share in host.Shares)
            {
                token.ThrowIfCancellationRequested();
                progress.Report($"{name} · Mapping {share.Drive}:");
                try
                {
                    WindowsNetwork.Remap(host, name, share, smb);
                    mapped++;
                }
                catch (Exception ex) { errors.Add($"{share.Drive}: {ex.Message}"); }
            }
        }
        var details = $"{name} · {saved}/{host.Logins.Count} credentials saved · {mapped}/{host.Shares.Count} drives mapped";
        if (skipped.Count > 0) details += $" · Skipped {string.Join(", ", skipped)}";
        if (smb == null && host.Shares.Count > 0) details += " · Drives require SMB credentials";
        foreach (var error in errors) details += $"\n    {error}";
        return (errors.Count == 0, mapped, details);
    }
}
