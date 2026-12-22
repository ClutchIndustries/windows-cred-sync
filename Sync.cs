namespace WindowsCredSync;

internal record SyncResult(bool Success, string Summary, string Details);

internal static class Sync
{
    public static async Task<SyncResult> ApplyAsync(Settings settings, IProgress<string> progress, CancellationToken token)
    {
        var results = await Task.WhenAll(settings.Hosts.Select(host =>
            Task.Run(() => ApplyHostAsync(host, progress, token), token)));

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
        Host host, IProgress<string> progress, CancellationToken token)
    {
        try { await Prerequisites.WaitAsync(host, progress, token); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, 0, $"{host.Name} · Skipped. {ex.Message}");
        }

        List<string> errors = [];
        int saved = 0, mapped = 0;
        bool smbReady = true;
        foreach (var login in host.Logins)
        {
            token.ThrowIfCancellationRequested();
            progress.Report($"{host.Name} · Saving {login.Service} credentials");
            try
            {
                WindowsNetwork.SaveCredential(host.Name, login);
                saved++;
            }
            catch (Exception ex)
            {
                errors.Add($"{login.Service} ({login.Address(host.Name)}) · {ex.Message}");
                if (login.Service == Service.SMB) smbReady = false;
            }
        }
        var smb = host.Logins.SingleOrDefault(c => c.Service == Service.SMB);
        if (smbReady)
        {
            foreach (var share in host.Shares)
            {
                token.ThrowIfCancellationRequested();
                progress.Report($"{host.Name} · Mapping {share.Drive}:");
                try
                {
                    WindowsNetwork.Remap(host.Name, share, smb);
                    mapped++;
                }
                catch (Exception ex) { errors.Add($"{share.Drive}: {ex.Message}"); }
            }
        }
        var details = $"{host.Name} · {saved}/{host.Logins.Count} credentials saved · {mapped}/{host.Shares.Count} drives mapped";
        foreach (var error in errors) details += $"\n    {error}";
        return (errors.Count == 0, mapped, details);
    }
}
