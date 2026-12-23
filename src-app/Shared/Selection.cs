using System.IO;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

[JsonConverter(typeof(JsonStringEnumConverter<MethodKind>))]
public enum MethodKind { Warp, WireGuard, Direct, NetBios }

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
        MethodKind.Direct => "Direct IP",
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
        if (Ip == "" && Kind == MethodKind.Direct || Ip != "" && !Lmhosts.IsAddress(Ip) ||
            Allowed.Any(ip => !Lmhosts.IsAddress(ip)) || Ip != "" && Allowed.Length > 0 && !Allowed.Contains(Ip))
            throw new InvalidDataException($"Check the IPv4 addresses for {name} · {Label}.");
    }
}

internal record Destination(string Ip, string Route, string? AdditionalIps = null)
{
    internal IEnumerable<string> Addresses => AdditionalIps == null ? [Ip] : AdditionalIps.Split(',').Prepend(Ip);
}
internal record Selection(ConnectionMethod Method, Destination Destination)
{
    internal string Description => $"{Method.Label} · {string.Join(", ", Destination.Addresses)} via {Destination.Route}";
}

internal record CheckResult(Selection? Selected, string[] Details, DateTimeOffset Checked, string Reason = "")
{
    internal string Summary => $"{Selected?.Description ?? "Unavailable"} · {Checked.LocalDateTime:T} · {Reason}";
}

internal static class Selector
{
    internal static async Task<CheckResult> ChooseAsync(Host host, Selection? active,
        Func<ConnectionMethod, CancellationToken, Task<Destination>> probe, bool testAll, CancellationToken token)
    {
        var order = host.Methods.AsEnumerable();
        if (!host.PreferPriority && active != null)
            order = order.OrderByDescending(m => m == active.Method);

        List<string> details = [];
        Selection? selected = null;
        foreach (var method in order)
        {
            token.ThrowIfCancellationRequested();
            string label = $"{method.Label} · {(method.Ip == "" ? method.Lookup(host.Name) : method.Ip)}";
            if (!host.Allows(method))
            {
                details.Add($"{label} · {(method.Enabled ? "Blocked by machine discovery settings" : "Disabled")}");
                continue;
            }
            try
            {
                var destination = await probe(method, token);
                token.ThrowIfCancellationRequested();
                selected ??= new(method, destination);
                details.Add($"{label} · {destination.Ip} via {destination.Route}");
                if (!testAll) break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                details.Add($"{label} · {ex.Message}");
            }
        }
        token.ThrowIfCancellationRequested();
        string reason = selected == null ? "No eligible method" :
            selected == active ? "Still available" :
            active == null ? "First available method" :
            !host.PreferPriority && host.Methods.Contains(active.Method) ? "Previous path failed" :
            $"Priority selection after {active.Method.Label}";
        return new(selected, details.ToArray(), DateTimeOffset.Now, reason);
    }
}
