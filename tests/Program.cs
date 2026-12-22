using System.Text.Json;
using WindowsCredSync;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

static void Check(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

var host = new Host { Name = "OFFICE", Methods = [
    new() { Kind = MethodKind.NetBios },
    new() { Kind = MethodKind.Warp, Ip = "10.0.0.1" },
    new() { Kind = MethodKind.WireGuard, Tunnel = "work", Ip = "10.0.0.1" },
    new() { Kind = MethodKind.Direct, Ip = "10.0.0.2" }
] };
HashSet<MethodKind> up = [];
List<MethodKind> tried = [];
Selection? active = null;
async Task Transition(MethodKind? expected, params MethodKind[] online)
{
    up = [.. online];
    tried.Clear();
    var result = await Selector.ChooseAsync(host, active, (method, _) =>
    {
        tried.Add(method.Kind);
        if (!up.Contains(method.Kind)) throw new IOException("Offline");
        return Task.FromResult(new Destination(method.Ip == "" ? "10.0.0.3" : method.Ip, method.Kind.ToString()));
    }, false, default);
    active = result.Selected;
    Check(active?.Method.Kind == expected, $"Expected {expected}, selected {active?.Method.Kind}");
}

await Transition(MethodKind.NetBios, MethodKind.NetBios);
var oldRevision = host.Revision;
var oldPin = LmhostsFile.Edit("", [host], false, host.Name, "10.0.0.3");
var policy = new Settings { Hosts = [host], AllowNetBiosDiscovery = false };
policy.Validate();
Check(host.Revision != oldRevision && host.Methods[0].Enabled, "Machine policy must override, not erase, host preferences");
Check(LmhostsFile.Edit(oldPin, [host], false, null, null) == "", "Old discovery pin survived policy change");
await Transition(MethodKind.Warp, MethodKind.NetBios, MethodKind.Warp);
Check(tried.SequenceEqual([MethodKind.Warp]), "Held NetBIOS method was probed after discovery was blocked");
await Transition(null, MethodKind.NetBios);
Check(!tried.Contains(MethodKind.NetBios), "NetBIOS fallback bypassed machine policy");
var savedPolicy = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(policy))!;
savedPolicy.Validate();
var diagnostic = await Selector.ChooseAsync(savedPolicy.Hosts.Single(), null, (method, _) =>
{
    tried.Add(method.Kind);
    return Task.FromResult(new Destination(method.Ip, "test"));
}, true, default);
Check(!tried.Contains(MethodKind.NetBios) && diagnostic.Details.Any(d => d.Contains("Blocked by machine")),
    "Diagnostics must skip and report blocked discovery");
policy.AllowNetBiosDiscovery = true;
policy.Validate();
await Transition(MethodKind.NetBios, MethodKind.NetBios);
await Transition(null);
await Transition(MethodKind.Warp, MethodKind.Warp, MethodKind.WireGuard);
await Transition(MethodKind.WireGuard, MethodKind.WireGuard, MethodKind.Direct);
await Transition(MethodKind.WireGuard, MethodKind.WireGuard, MethodKind.NetBios);
Check(tried.SequenceEqual([MethodKind.WireGuard]), "Holding must avoid probing or starting higher methods");
host.PreferPriority = true;
await Transition(MethodKind.NetBios, MethodKind.WireGuard, MethodKind.NetBios);
host.Methods[0].Enabled = false;
await Transition(MethodKind.Direct, MethodKind.NetBios, MethodKind.Direct);
Check(!tried.Contains(MethodKind.NetBios), "Disabled method ran");
using var canceled = new CancellationTokenSource();
try
{
    await Selector.ChooseAsync(host, active, (method, _) =>
    {
        canceled.Cancel();
        return Task.FromResult(new Destination(method.Ip, "old"));
    }, false, canceled.Token);
    throw new Exception("Stale probe was accepted");
}
catch (OperationCanceledException) when (canceled.IsCancellationRequested) { }

var settings = JsonSerializer.Deserialize<Settings>("""
    {"Hosts":[{"Name":"OFFICE","ExpectedIp":"10.0.0.1, 10.0.0.2","Tunnel":"work","StartTunnel":true,
      "Alternatives":[{"Name":"other.example","CheckNetBios":false,"ExpectedIp":"10.0.0.3"}],
      "Logins":[{"Service":"SMB","Target":""}]}]}
    """)!;
settings.Validate();
var migrated = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(settings))!.Hosts.Single();
Check(migrated.Methods.Count == 3 && migrated.Methods[1] is
    { Kind: MethodKind.WireGuard, Ip: "10.0.0.2", StartTunnel: true, Tunnel: "work" } &&
    migrated.Methods[2].AllowedIps == "10.0.0.3", "Lost legacy policy");
Check(migrated.Logins.Single().Key(migrated.Name) == "OFFICE/SMB/OFFICE" &&
    migrated.Logins.Single().Targets(migrated).SequenceEqual(["OFFICE","other.example"]), "Changed credential keys");

var vpn = new Routes.Row { Dest = 1, Mask = uint.MaxValue, Index = 4, Metric = 25 };
var lan = new Routes.Row { Dest = 1, Mask = uint.MaxValue, Index = 5, Metric = 25 };
Check(Routes.IsAmbiguous([vpn, lan], 1, 4), "Equal routes must fail");
lan.Metric++;
Check(!Routes.IsAmbiguous([vpn, lan], 1, 4) && Routes.IsAmbiguous([vpn, lan], 1, 5), "Wrong route accepted");
var manual = "127.0.0.1 localhost # manual\r\n";
var pinned = LmhostsFile.Edit(manual, [migrated], false, "OFFICE", "10.0.0.2");
Check(pinned != manual && LmhostsFile.Edit(pinned, [migrated], false, "OFFICE", "10.0.0.2") == pinned &&
    LmhostsFile.Edit(pinned, [migrated], false, "OFFICE", null) == manual, "Managed entry cleanup");
try
{
    LmhostsFile.Edit("10.0.0.5 server OFFICE\n", [migrated], false, "OFFICE", "10.0.0.2");
    throw new Exception("Manual alias conflict missed");
}
catch (InvalidDataException) { }
var body = System.Text.Encoding.ASCII.GetBytes("ServerName;OFFICE;InstanceName;SQLEXPRESS;tcp;51914;;");
byte[] packet = [5, (byte)body.Length, 0, ..body];
Check(Probes.ParseInstance(packet, "sqlexpress") == 51914, "SQL Browser port");
try
{
    Probes.ParseInstance(packet, "OTHER");
    throw new Exception("Wrong SQL instance accepted");
}
catch (IOException) { }
Console.WriteLine("Selection, migration, route, name file and SQL Browser checks passed.");
