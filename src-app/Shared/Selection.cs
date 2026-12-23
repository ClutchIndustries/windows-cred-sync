using System.IO;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

// Value 4 is reserved for the retired Windows resolver in older settings.
[JsonConverter(typeof(JsonStringEnumConverter<MethodKind>))]
public enum MethodKind { Warp, WireGuard, Direct, NetBios, FixedIp = 5 }

public sealed record ConnectionMethod
{
    public MethodKind Kind { get; set; } = MethodKind.NetBios;
    public bool Enabled { get; set; } = true;
    public string Ip { get; set; } = "";
    public string Alias { get; set; } = "";
    public string AllowedIps { get; set; } = "";
    public string Tunnel { get; set; } = "";
    public bool StartTunnel { get; set; }

    internal string Lookup(string name) => Alias.Length == 0 ? name : Alias;
    internal string[] Allowed => AllowedIps == "" ? [] : AllowedIps.Split(',', StringSplitOptions.TrimEntries);
    internal string Label => Kind switch
    {
        MethodKind.Warp => "Cloudflare WARP",
        MethodKind.WireGuard => $"WireGuard {Tunnel}",
        MethodKind.Direct => "Ping IP",
        MethodKind.FixedIp => "Fixed IP",
        MethodKind.NetBios => "Local NetBIOS Resolution",
        _ => throw new InvalidDataException("Unknown connection method.")
    };

    internal void Validate(string name)
    {
        Ip = Ip.Trim();
        Alias = Alias.Trim();
        Tunnel = Tunnel.Trim();
        AllowedIps = AllowedIps.Trim();
        HostEndpoint.ValidateName(Lookup(name));
        if (!Enum.IsDefined(Kind)) throw new InvalidDataException($"Unknown method for {name}.");
        if (Kind == MethodKind.NetBios && (Lookup(name).Length > 15 || Lookup(name).Contains('.')))
            throw new InvalidDataException($"Enter a short NetBIOS name of up to 15 characters for {name}.");
        if (Kind == MethodKind.WireGuard && !Regex.IsMatch(Tunnel, @"^[a-zA-Z0-9_=+.-]{1,32}$"))
            throw new InvalidDataException($"Check the WireGuard tunnel name for {name}.");
        if (Kind == MethodKind.NetBios) Ip = "";
        bool requiresIp = Kind is MethodKind.Direct or MethodKind.FixedIp;
        if ((requiresIp || Ip != "") && !Lmhosts.IsAddress(Ip) ||
            Allowed.Any(ip => !Lmhosts.IsAddress(ip)) || Ip != "" && Allowed.Length > 0 && !Allowed.Contains(Ip))
            throw new InvalidDataException($"Check the IPv4 addresses for {name} ({Label}).");
    }
}

internal record Destination(string Ip, string? Route, string? AdditionalIps = null)
{
    internal IEnumerable<string> Addresses => AdditionalIps == null ? [Ip] : AdditionalIps.Split(',').Prepend(Ip);
    internal string Display => Route == null ? Ip : $"{string.Join(", ", Addresses)} via {Route}";
}

internal record Selection(ConnectionMethod Method, Destination Destination)
{
    internal bool IsFixedPin(Host host) => host.UseLmhosts && Method.Kind == MethodKind.FixedIp;
}

internal record MethodCheck(int Priority, string Outcome, Destination? Destination = null, string? Error = null);
internal record CheckResult(Selection? Selected, string[] Details, DateTimeOffset Checked, string Reason = "",
    MethodCheck[]? Attempts = null, CheckResult? LastLive = null, string? ManagedEntry = null);

internal static class Selector
{
    internal static async Task<CheckResult> ChooseAsync(Host host, Selection? active,
        Func<ConnectionMethod, CancellationToken, Task<Destination>> probe, bool testAll, CancellationToken token)
    {
        var order = host.Methods.Select((method, index) => (method, priority: index + 1));
        if (!host.PreferPriority && active != null)
            order = order.OrderByDescending(entry => entry.method == active.Method);

        List<string> details = [];
        List<MethodCheck>? attempts = testAll ? [] : null;
        Selection? selected = null;
        foreach (var (method, priority) in order)
        {
            token.ThrowIfCancellationRequested();
            void Record(string outcome, Destination? destination = null, string? error = null)
            {
                if (attempts != null)
                {
                    attempts.Add(new(priority, outcome, destination, error));
                    return;
                }
                string target = method.Ip == "" ? method.Lookup(host.Name) : method.Ip;
                string result = destination?.Display ?? error ?? outcome;
                details.Add($"{method.Label} ({target}) - {result}");
            }
            if (!host.Allows(method))
            {
                Record(method.Enabled ? "Blocked by machine discovery settings" : "Disabled");
                continue;
            }
            try
            {
                var destination = await probe(method, token);
                token.ThrowIfCancellationRequested();
                selected ??= new(method, destination);
                Record("Passed", destination);
                if (!testAll) break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Record("Failed", error: ex.Message);
            }
        }
        token.ThrowIfCancellationRequested();
        string reason = selected == null ? "No eligible method" :
            selected == active ? "Still available" :
            active == null ? "First available method" :
            selected.Method.Kind == MethodKind.NetBios && selected.Method == active.Method &&
                selected.Destination.Ip != active.Destination.Ip ? "NetBIOS address changed" :
            !host.PreferPriority && host.Methods.Contains(active.Method) ? "Previous path failed" :
            $"Priority selection after {active.Method.Label}";
        return new(selected, details.ToArray(), DateTimeOffset.Now, reason, attempts?.ToArray());
    }
}
