using System.Net;
using System.Text.Json;
using WindowsCredSync;
using ServiceState = WindowsCredSync.ServiceRestart.State;
using ServiceStatus = WindowsCredSync.ServiceRestart.ServiceStatus;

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

static int Restart(ServiceStatus[] states, int[] stopResults, int[] startResults)
{
    int reads = 0, stops = 0, starts = 0;
    int result = ServiceRestart.Restart(() => states[reads++], () => stopResults[stops++],
        () => startResults[starts++], () => { });
    Check(reads == states.Length && stops == stopResults.Length && starts == startResults.Length,
        "Unexpected service restart sequence");
    return result;
}

ServiceStatus running = new() { State = ServiceState.Running, Accepted = 1 };
ServiceStatus stopping = new() { State = ServiceState.StopPending };
ServiceStatus stopped = new() { State = ServiceState.Stopped };
ServiceStatus starting = new() { State = ServiceState.StartPending };
Check(Restart([running, stopping, stopped, stopped, starting, running], [1061], [1061, 0]) == 0,
    "A transient control error left the service stopped");
Check(Restart([starting, running, running, stopping, stopped, starting, running], [0], [0]) == 0,
    "An accepted stop was sent twice or startup was not confirmed");
Check(Restart([stopped, starting, running], [], [1056]) == 0, "Concurrent startup failed");
Check(Restart([running], [5], []) == 5, "Access denial was ignored");
Check(Restart([stopping, stopped, starting, new() { State = ServiceState.Stopped, ExitCode = 1064 }], [], [0]) == 1064,
    "Startup failure was lost");

// Simulate a Windows call that ignores cancellation and returns after the UI has stopped waiting.
var blocked = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
var discovered = new Host { Name = "OFFICE" };
var attempt = new ConnectionAttempt
{
    Stage = "testing folder access for drive Z:",
    Check = new(new(discovered.Methods.Single(), new("10.0.0.3", "LAN")), [], DateTimeOffset.Now),
    Verified = true,
    Smb = "Passed"
};
attempt.Folders.Enqueue(new("X", null, 12));
try
{
    await attempt.RunAsync(_ => blocked.Task, default, TimeSpan.FromMilliseconds(100))
        .WaitAsync(TimeSpan.FromSeconds(3));
    throw new Exception("A stalled drive check succeeded");
}
catch (TimeoutException ex)
{
    var timedOut = attempt.FailedTest(discovered, ex);
    Check(!blocked.Task.IsCompleted && timedOut.Error!.Contains(attempt.Stage) && !timedOut.Passed &&
        timedOut.FailedOperation == attempt.Stage && timedOut.Folders is [{ Drive: "X", ElapsedMs: 12 }] &&
        timedOut.Verified && timedOut.Check?.Selected?.Destination.Ip == "10.0.0.3" && timedOut.Smb == "Passed",
        "A blocked folder check lost the timeout or earlier successful results");
}
using (var cancelTest = new CancellationTokenSource())
{
    var pending = new ConnectionAttempt().RunAsync(_ => blocked.Task, cancelTest.Token);
    cancelTest.Cancel();
    try
    {
        await pending.WaitAsync(TimeSpan.FromSeconds(3));
        throw new Exception("A canceled connection test succeeded");
    }
    catch (OperationCanceledException) { }
}
blocked.SetResult(true);

var defaults = new Host();
Check(defaults.UseLmhosts && defaults.Methods.Single() is { Kind: MethodKind.NetBios, Label: "Local NetBIOS Resolution" },
    "New hosts should pin local NetBIOS names");

var fixedSettings = JsonSerializer.Deserialize<Settings>("""
    {"AllowNetBiosDiscovery":false,"Hosts":[{"Name":"FILES","Methods":[
        {"Kind":"FixedIp","Ip":"192.0.2.10"},{"Kind":"Direct","Ip":"192.0.2.11","Enabled":false}]}]}
    """)!;
fixedSettings.Validate();
var files = fixedSettings.Hosts.Single();
Check(files.Methods[1].Label == "Ping IP", "Existing Direct methods must display as Ping IP");
var fixedMethod = files.Methods[0];
Invalid(() => (fixedMethod with { Ip = "" }).Validate(files.Name), "Fixed IP accepted a missing address");
Invalid(() => (fixedMethod with { Ip = "::1" }).Validate(files.Name), "Fixed IP accepted IPv6");
Invalid(() => (fixedMethod with { AllowedIps = "192.0.2.11" }).Validate(files.Name), "Fixed IP bypassed address restrictions");
var fixedCheck = await Selector.ChooseAsync(files, null, (method, token) =>
    Probes.CheckAsync(files, method, false, "192.0.2.11", token), false, default);
Check(fixedCheck.Selected is { Method.Label: "Fixed IP", Destination: { Ip: "192.0.2.10", Route: null } } &&
    fixedCheck.Selected.IsFixedPin(files), "Fixed IP must select the configured address without network access");
var fixedEntry = LmhostsFile.Edit("", [files], files.Name, fixedCheck.Selected!.Destination.Ip);
Check(LmhostsFile.ManagedEntry(LmhostsFile.Edit(fixedEntry, [files]), files.Name) == "192.0.2.10",
    "The configured fixed address must survive pruning");

var server = Discovery.NameQuery("office", 0x20);
var computer = Discovery.NameQuery("OFFICE", 0x00);
Check(server.AsSpan(13, 32).SequenceEqual("EPEGEGEJEDEFCACACACACACACACACACA"u8) &&
    computer.AsSpan(13, 30).SequenceEqual(server.AsSpan(13, 30)) && computer.AsSpan(43, 2).SequenceEqual("AA"u8),
    "Incorrect NetBIOS name or suffix");
var sender = new IPEndPoint(IPAddress.Parse("10.0.0.3"), 137);
byte[] Reply(byte[] query, params byte[] records) =>
    [query[0], query[1], 0x85, 0, 0, 0, 0, 1, 0, 0, 0, 0, ..query[12..], 0, 0, 0, 60, 0, (byte)records.Length, ..records];
var single = Reply(server, 0x60, 0, 10, 0, 0, 3);
var multiple = Reply(computer, 0x60, 0, 10, 0, 0, 4, 0x60, 0, 10, 0, 0, 3);
Check(Discovery.IsAnswer(single, server, sender) && Discovery.IsAnswer(multiple, computer, sender),
    "Missed a server or multihomed computer reply");
Check(!Discovery.IsAnswer(Reply(computer, 0x80, 0, 10, 0, 0, 3), computer, sender) &&
    !Discovery.IsAnswer(Reply(computer, 0, 0, 10, 0, 0, 4), computer, sender) &&
    !Discovery.IsAnswer(multiple.AsSpan(..^1), computer, sender) && !Discovery.IsAnswer(single, computer, sender),
    "Accepted a group, unrelated address, truncated reply or mismatched query");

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
var otherEntries = "10.0.0.5 OFFICE # manual\r\n10.0.0.6\tOTHER\t#PRE # WindowsCredSync\r\n";
Check(LmhostsFile.ManagedEntry(otherEntries + oldPin, "office") == "10.0.0.3" &&
    LmhostsFile.ManagedEntry(otherEntries, "OFFICE") == "Absent" &&
    LmhostsFile.ManagedEntry(oldPin + oldPin, host.Name) == "Multiple managed entries",
    "LMHOSTS report included another entry or missed a duplicate");
var renewed = await Selector.ChooseAsync(host, active, (method, _) =>
    Task.FromResult(new Destination("10.0.0.4", "NetBios")), false, default);
var current = renewed.Selected!;
Check(current.Method.Kind == MethodKind.NetBios && renewed.Reason == "NetBIOS address changed" &&
    LmhostsFile.Edit(oldPin, [host], host.Name, current.Destination.Ip) == "10.0.0.4\tOFFICE\t#PRE # WindowsCredSync\r\n",
    "A new NetBIOS reply must replace the old DHCP pin");
var addresses = await Routes.DestinationAddressesAsync(host, current, host.Name, default);
Check(addresses.Single().Equals(IPAddress.Parse("10.0.0.4")), "Verification did not use the direct NetBIOS reply");
var restricted = current with { Method = current.Method with { Alias = "OFFICE2", AllowedIps = "10.0.0.4" } };
Check((await Routes.DestinationAddressesAsync(host, restricted, "OFFICE2", default)).SequenceEqual(addresses),
    "A restricted NetBIOS alias must use the same direct reply");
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
Check(!tried.Contains(MethodKind.NetBios) && diagnostic.Attempts![0].Outcome.Contains("Blocked by machine"),
    "Diagnostics must skip and report blocked discovery");

var reportHost = savedPolicy.Hosts.Single();
reportHost.Credential = new() { Smb = true, Generic = true, GenericTarget = "Private target" };
reportHost.Shares.Add(new() { Drive = "Z", Path = "Data" });
var live = new CheckResult(diagnostic.Selected, [], DateTimeOffset.Now, "Still available");
var probe = JsonSerializer.Deserialize<CheckResult>(JsonSerializer.Serialize(diagnostic with
    { LastLive = live, ManagedEntry = "10.0.0.1" }))!;
var report = new ConnectionDiagnostics("v1.2.3") { Settings = savedPolicy };
var failed = new Host { Name = "OTHER", Methods = [.. reportHost.Methods] };
savedPolicy.Hosts.Add(failed);
savedPolicy.Hosts.Add(new() { Name = "PENDING" });
report.Results.Add(failed, new(failed, probe, Error: "Route changed"));
var mapping = new DriveReport("Z", @"\\OFFICE\Data", "10.0.0.1", DateTimeOffset.Now)
    { Mapping = "Disconnected", Profile = "Configured path" };
report.Results.Add(reportHost, new(reportHost, probe, true, "Passed", [new("Z", "Access denied", 10, 5)])
{
    Drives = [mapping.Snapshot("WNetAddConnection2", "Failed", new System.ComponentModel.Win32Exception(67))],
    Port = new("10.0.0.1", "Connected", 30),
    SavedSmb = "Saved",
    SignInMs = 120
});
var output = report.Format("Canceled");
var fields = output.Split(Environment.NewLine).Select(line => line.Trim()).ToArray();
bool Field(string label, string value) =>
    fields.Any(line => line.StartsWith(label + " ", StringComparison.Ordinal) && line[label.Length..].TrimStart() == value);
Check(Field("Run status", "Canceled") && Field("Hosts failed", "2") && Field("Hosts unfinished", "1") &&
    output.IndexOf("OFFICE", StringComparison.Ordinal) < output.IndexOf("OTHER", StringComparison.Ordinal) &&
    Field("Verification error", "Route changed") && Field("Selection reason", "Still available") &&
    Field("Outcome", "Blocked by machine discovery settings") && Field("IPv4 address", "10.0.0.1") && Field("Route", "test") &&
    Field("Drive", "Z:") && Field("Path", @"\\OFFICE\Data") && Field("Error", "Access denied") &&
    Field("Operation", "WNetAddConnection2") && Field("Windows error", "67") && Field("SMB sign-in", "Passed") &&
    Field("Prior mapping", "Disconnected") && Field("Saved profile", "Configured path") &&
    Field("LMHOSTS file entry", "10.0.0.1") && Field("TCP port", "445") && Field("Connection", "Connected") &&
    Field("Sign-in target", @"\\OFFICE\IPC$") && Field("Windows error", "5") && Field("Sign-in time (ms)", "120") &&
    !output.Contains("Private target"), "Diagnostic report lost fields, order or privacy");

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
Check(migrated.Credential.Smb && migrated.CredentialKey == "OFFICE/SMB/OFFICE", "Changed credential key");

var legacy = JsonSerializer.Deserialize<Settings>("""
    {"Hosts":[{"Name":"DESK","Methods":[{"Kind":"Windows"},{"Kind":"NetBios"},{"Kind":4}],
      "Logins":[{"Id":"a775c646ca96482da9e1219b06e36746","Name":"Office account","Uses":"SMB, RDP"}]}]}
    """)!;
legacy.Validate();
var desk = legacy.Hosts.Single();
Check(desk.Methods.Single().Kind == MethodKind.NetBios && desk.Credential is { Smb: true, Rdp: true } &&
    desk.CredentialName == "DESK Credentials" && desk.CredentialKey == "DESK/a775c646ca96482da9e1219b06e36746" &&
    !JsonSerializer.Serialize(desk).Contains("Logins"), "Retired method or lost host credential");

var combined = new Login { Smb = true, Rdp = true, Windows = true, Generic = true, WindowsTarget = "APP", GenericTarget = "APP" };
migrated.Credential = combined;
migrated.Shares.Add(new() { Drive = "Z", Path = "Data" });
var configured = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(new Settings { Hosts = [migrated] }))!;
configured.Validate();
var office = configured.Hosts.Single();
Check(office.Credential == combined && office.Revision == migrated.Revision &&
    combined.Targets(office).SequenceEqual([
        (CredentialUse.SMB, "OFFICE"), (CredentialUse.SMB, "other.example"),
        (CredentialUse.RDP, "TERMSRV/OFFICE"), (CredentialUse.RDP, "TERMSRV/other.example"),
        (CredentialUse.Windows, "APP"), (CredentialUse.Generic, "APP")]), "Incorrect credential destinations");
office.Credential.Smb = false;
Check(!office.Credential.Smb && office.Credential.Rdp && office.CredentialKey == migrated.CredentialKey,
    "Changing one use changed another use or the saved sign-in");
Invalid(configured.Validate, "Drive accepted without SMB");
office.Credential = combined with { WindowsTarget = "termsrv/office" };
Invalid(configured.Validate, "Overlapping Windows and RDP targets accepted");
office.Credential = combined with { GenericTarget = "" };
Invalid(configured.Validate, "Missing generic target");
office.Shares.Clear();
office.Credential.Uses = CredentialUse.None;
configured.Validate();
Check(!office.Credential.Configured && !office.Credential.Targets(office).Any(), "Empty uses still requested a sign-in");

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
Console.WriteLine("Service restart, NetBIOS, selection, diagnostics, migration, credential, route and LMHOSTS checks passed.");
