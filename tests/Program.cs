using System.Text.Json;
using WindowsCredSync;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

static void Check(bool condition, string message)
{
    if (!condition) throw new Exception(message);
}

static void Invalid(Action validate, string message)
{
    try { validate(); }
    catch (InvalidDataException) { return; }
    throw new Exception(message);
}

var defaults = new Host();
Check(defaults.UseLmhosts && defaults.Methods.Single() is { Kind: MethodKind.NetBios, Label: "Local NetBIOS Resolution" },
    "New hosts should pin local NetBIOS names");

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
var oldPin = LmhostsFile.Edit("", [host], host.Name, "10.0.0.3");
var policy = new Settings { Hosts = [host], AllowNetBiosDiscovery = false };
policy.Validate();
Check(host.Revision != oldRevision && host.Methods[0].Enabled, "Machine policy must override, not erase, host preferences");
Check(LmhostsFile.Edit(oldPin, [host]) == "", "Old discovery pin survived policy change");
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
      "Alternatives":[{"Name":"other.example","CheckNetBios":false,"ExpectedIp":"10.0.0.3","Tunnel":"other"}],
      "Logins":[{"Service":"SMB","Target":""}]}]}
    """)!;
settings.Validate();
var migrated = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(settings))!.Hosts.Single();
Check(migrated.Methods.Count == 3 && migrated.Methods[1] is
    { Kind: MethodKind.WireGuard, Ip: "10.0.0.2", StartTunnel: true, Tunnel: "work" } &&
    migrated.Methods[2].AllowedIps == "10.0.0.3", "Lost legacy policy");
Check(migrated.SmbLogin?.Key(migrated.Name) == "OFFICE/SMB/OFFICE", "Changed credential key");

var legacy = JsonSerializer.Deserialize<Settings>("""
    {"Hosts":[{"Name":"DESK","Methods":[{"Kind":"Windows"},{"Kind":"NetBios"},{"Kind":4}],
      "Logins":[{"Service":2},{"Service":"Generic","Target":"app/client"},{"Service":3,"Target":"REMOTE"}]}]}
    """)!;
legacy.Validate();
var desk = legacy.Hosts.Single();
Check(desk.Methods.Single().Kind == MethodKind.NetBios &&
    desk.Logins.Select(l => l.Key(desk.Name)).SequenceEqual(["DESK/RDP/TERMSRV/DESK","DESK/Generic/app/client","DESK/Windows/REMOTE"]),
    "Retired method or lost legacy credentials");

var combined = new Login(Guid.NewGuid().ToString("N"), "Office account",
    CredentialUse.SMB | CredentialUse.RDP | CredentialUse.Windows | CredentialUse.Generic, "APP", "APP");
migrated.Logins[0] = combined;
migrated.Shares.Add(new() { Drive = "Z", Path = "Data" });
var configured = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(new Settings { Hosts = [migrated] }))!;
configured.Validate();
var office = configured.Hosts.Single();
Check(office.SmbLogin == combined && office.Revision == migrated.Revision &&
    combined.Targets(office).SequenceEqual([
        (CredentialUse.SMB, "OFFICE"), (CredentialUse.SMB, "other.example"),
        (CredentialUse.RDP, "TERMSRV/OFFICE"), (CredentialUse.RDP, "TERMSRV/other.example"),
        (CredentialUse.Windows, "APP"), (CredentialUse.Generic, "APP")]), "Incorrect credential destinations");
office.Logins[0] = combined with { Name = "Renamed", Uses = CredentialUse.RDP };
Check(office.SmbLogin == null && office.Logins[0].Key(office.Name) == combined.Key(office.Name),
    "Changing uses or name changed the saved sign-in");
Invalid(configured.Validate, "Drive accepted without SMB");
office.Logins[0] = combined with { WindowsTarget = "termsrv/office" };
Invalid(configured.Validate, "Overlapping Windows and RDP targets accepted");
Invalid((combined with { Uses = CredentialUse.None }).Validate, "No credential use selected");
Invalid((combined with { GenericTarget = "" }).Validate, "Missing generic target");

var vpn = new Routes.Row { Dest = 1, Mask = uint.MaxValue, Index = 4, Metric = 25 };
var lan = new Routes.Row { Dest = 1, Mask = uint.MaxValue, Index = 5, Metric = 25 };
Check(Routes.IsAmbiguous([vpn, lan], 1, 4), "Equal routes must fail");
lan.Metric++;
Check(!Routes.IsAmbiguous([vpn, lan], 1, 4) && Routes.IsAmbiguous([vpn, lan], 1, 5), "Wrong route accepted");
var manual = "127.0.0.1 localhost # manual\r\n";
var pinned = LmhostsFile.Edit(manual, [migrated], "OFFICE", "10.0.0.2");
Check(pinned == manual + "10.0.0.2\tOFFICE\t#PRE # WindowsCredSync\r\n" &&
    LmhostsFile.Edit(pinned, [migrated], "OFFICE", "10.0.0.2") == pinned &&
    LmhostsFile.Edit(pinned, [migrated], "OFFICE") == manual, "Managed LMHOSTS entry cleanup");
Invalid(() => LmhostsFile.Edit("10.0.0.5 server OFFICE\n", [migrated], "OFFICE", "10.0.0.2"), "Manual alias conflict missed");
Console.WriteLine("Selection, migration, credential, route and LMHOSTS checks passed.");
