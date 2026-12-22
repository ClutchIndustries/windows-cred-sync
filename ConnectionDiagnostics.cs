using System.IO;
using System.Text;

namespace WindowsCredSync;

internal static class ConnectionDiagnostics
{
    internal static async Task<string> RunAsync(Settings settings, Action<string> log, CancellationToken token)
    {
        bool serviceReady = false;
        try
        {
            await LmhostsClient.SendAsync("STATUS", token);
            serviceReady = true;
            log("LMHOSTS service · responding");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log($"LMHOSTS service · {ex.Message} Check that Windows Cred Sync LMHOSTS is running.");
        }

        int passed = 0, count = 0;
        foreach (var host in settings.Hosts)
        {
            foreach (var endpoint in host.Endpoints)
            {
                token.ThrowIfCancellationRequested();
                count++;
                log("");
                log(endpoint == host ? $"[{host.Name}]" : $"[{endpoint.Name}]  Alternative for {host.Name}");
                try
                {
                    if (await TestAsync(endpoint, log, token))
                    {
                        passed++;
                        log("PASS · Name verification succeeded.");
                    }
                    else log("CHECK · Review the connection requirements above.");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log($"FAIL · {ex.Message}");
                }
            }
        }
        string summary = $"{passed} of {count} names verified" + (serviceReady ? "" : " · Service unavailable");
        log("");
        log(summary);
        return summary;
    }

    private static async Task<bool> TestAsync(HostEndpoint endpoint, Action<string> log, CancellationToken token)
    {
        bool ready = true;
        if (endpoint.Tunnel.Length > 0)
        {
            if (!Prerequisites.TunnelUp(endpoint.Tunnel))
            {
                log($"WireGuard {endpoint.Tunnel} · down or missing. Connect the tunnel and test again. Network lookups skipped.");
                return false;
            }
            log($"WireGuard {endpoint.Tunnel} · up");
        }

        string? pin = null;
        if (endpoint.CheckNetBios)
        {
            log($"NetBIOS enabled · IP priority · {(endpoint.Addresses.Count == 0 ? "local resolution" : endpoint.ExpectedIp)}");
            pin = await Lmhosts.SelectPinAsync(endpoint, token, log);
            log(pin == null ? "Selection · local name resolution" : $"First responding IP · {pin}");
            try
            {
                var entries = ReadOverrides(endpoint.Name);
                log("Current LMHOSTS entries · " + (entries.Length == 0 ? "none" : string.Join(", ", entries)));
                if (pin == null ? entries.Length > 0 : !entries.SequenceEqual([pin]))
                {
                    log("The current file differs from the ping selection. Apply to refresh managed entries. Ask an administrator to check manual entries.");
                    ready = false;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log($"Cannot inspect LMHOSTS · {ex.Message}");
                ready = false;
            }
        }
        else
        {
            log("NetBIOS disabled · Allowed Windows addresses · " +
                (endpoint.Addresses.Count == 0 ? "any resolved address" : endpoint.ExpectedIp));
        }
        await Prerequisites.ResolveAsync(endpoint, pin, token, log);
        return ready;
    }

    private static string[] ReadOverrides(string name)
    {
        string path = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "lmhosts");
        try
        {
            return File.ReadLines(path, Encoding.Latin1)
                .Select(line => line.Split('#', 2)[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                .Where(parts => parts.Length >= 2 && name.Equals(parts[1], StringComparison.OrdinalIgnoreCase))
                .Select(parts => parts[0]).ToArray();
        }
        catch (FileNotFoundException) { return []; }
    }
}
