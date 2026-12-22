namespace WindowsCredSync;

internal static class ConnectionDiagnostics
{
    internal static async Task<string> RunAsync(Settings settings, UserCredentials credentials,
        Action<string> result, Action<string> log, CancellationToken token)
    {
        int passed = 0;
        var tests = settings.Hosts.Select(async host =>
        {
            try
            {
                var check = await Task.Run(() => Sync.For(host).CheckAsync(host, credentials, true, token), token);
                token.ThrowIfCancellationRequested();
                if (check.Success) passed++;
                result($"{host.Name} · {check.Check.Summary}");
                foreach (var detail in check.Check.Details) log($"    {detail}");
                foreach (var message in check.Messages) result($"    {message}");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                result($"{host.Name} · Test failed. {ex.Message}");
            }
        });
        await Task.WhenAll(tests);
        return $"{passed} of {settings.Hosts.Count} hosts passed";
    }
}
