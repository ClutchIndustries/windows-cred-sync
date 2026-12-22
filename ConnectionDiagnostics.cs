using System.IO;
using System.Text;

namespace WindowsCredSync;

internal static class ConnectionDiagnostics
{
    internal static async Task<string> RunAsync(Settings settings, UserCredentials credentials,
        Action<string> log, Action<string> result, CancellationToken token)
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
            result("Windows Cred Sync needs help from your administrator. The background service isn't responding.");
        }

        int passed = 0, count = 0, skipped = 0;
        foreach (var host in settings.Hosts)
        {
            result(host.Name);
            HostEndpoint? selected = null;
            foreach (var endpoint in host.Endpoints)
            {
                token.ThrowIfCancellationRequested();
                log("");
                log(endpoint == host ? $"[{host.Name}]" : $"[{endpoint.Name}]  Alternative for {host.Name}");
                try
                {
                    if (await TestAsync(endpoint, log, token))
                    {
                        selected ??= endpoint;
                        log("PASS · Name verification succeeded.");
                    }
                    else log("CHECK · Review the connection requirements above.");
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log($"FAIL · {ex.Message}");
                }
            }

            count++;
            if (selected == null)
                result("  Couldn't find this computer. Check your network or VPN and try again.");
            else
            {
                passed++;
                result($"  Found {selected.Name} on your network.");
            }

            // Check all routes above, but try each password only once, on the route sync would use.
            foreach (var login in host.Logins.Where(l => l.Service == Service.SMB))
            {
                token.ThrowIfCancellationRequested();
                var key = login.Key(host.Name);
                var saved = credentials.Get(key);
                if (saved == null || selected == null)
                {
                    skipped++;
                    var reason = saved != null ? "No connection available." :
                        credentials.Decided(key) ? "You skipped this sign-in." : "Choose Change to add a sign-in.";
                    result($"  {login.Label} · Not tested. {reason}");
                    continue;
                }
                count++;
                log($"Testing {login.Service} · {login.Address(selected.Name)}");
                try
                {
                    var folders = await Task.Run(() =>
                        WindowsNetwork.TestFolders(host, selected.Name, saved, token), token).WaitAsync(token);
                    passed++;
                    result($"  {login.Label} · Sign-in worked.");
                    foreach (var folder in folders)
                    {
                        count++;
                        if (folder.Error == null)
                        {
                            passed++;
                            result($"  {folder.Drive}: · Folder opened.");
                        }
                        else
                        {
                            result($"  {folder.Drive}: · Couldn't open this folder. Ask your administrator to check access.");
                            log(folder.Error);
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    result($"  {login.Label} · {AccessError(ex)}");
                    log($"FAIL · {login.Service} · {ex.Message}");
                }
            }
            result("");
        }
        string summary = $"{passed} of {count} checks passed" +
            (skipped == 0 ? "" : $" · {skipped} skipped") + (serviceReady ? "" : " · Service needs attention");
        log("");
        log(summary);
        return summary;
    }

    private static string AccessError(Exception error) => error switch
    {
        System.ComponentModel.Win32Exception { NativeErrorCode: 86 or 1326 } =>
            "Sign-in failed. Choose Change to check your user name and password.",
        System.ComponentModel.Win32Exception { NativeErrorCode: 5 } =>
            "Access denied. Ask your administrator to check your permissions.",
        _ => "Couldn't connect. See Technical details or copy the report for your support team."
    };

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
        if (endpoint.ManageLmhosts && endpoint.Addresses.Count > 0)
        {
            log($"LMHOSTS address priority · {endpoint.ExpectedIp}");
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
            log(endpoint.Addresses.Count == 0 ? "Using Windows name resolution" :
                $"Allowed Windows addresses · {endpoint.ExpectedIp}");
        }
        await Prerequisites.ResolveAsync(endpoint, pin, token, log);
        return ready && (endpoint.Tunnel.Length == 0 || Prerequisites.TunnelUp(endpoint.Tunnel));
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
