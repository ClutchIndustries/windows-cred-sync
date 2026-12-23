using System.Diagnostics;
using System.Text;

namespace WindowsCredSync;

internal record FolderTest(string Drive, string? Error, long? ElapsedMs = null, int? Code = null);
internal record PortTest(string Ip, string Outcome, long ElapsedMs, int? Code = null);
internal record DriveReport(string Drive, string Path, string Ip, DateTimeOffset Started)
{
    private readonly long _start = Stopwatch.GetTimestamp();
    internal string? Mapping { get; init; }
    internal string? Profile { get; init; }
    internal string? Operation { get; init; }
    internal string Outcome { get; init; } = "In progress";
    internal long ElapsedMs { get; init; }
    internal int? Code { get; init; }
    internal string? Error { get; init; }
    internal DriveReport Snapshot(string operation, string outcome, Exception? error = null) =>
        this with
        {
            ElapsedMs = (long)Stopwatch.GetElapsedTime(_start).TotalMilliseconds,
            Operation = operation, Outcome = outcome, Error = error?.Message,
            Code = (error as System.ComponentModel.Win32Exception)?.NativeErrorCode
        };
}

internal record HostTest(Host Host, CheckResult? Check, bool Verified = false, string Smb = "Not tested",
    IReadOnlyList<FolderTest>? Folders = null, string? Error = null)
{
    internal string? FailedOperation { get; init; }
    internal int? WindowsError { get; init; }
    internal long ElapsedMs { get; init; }
    internal PortTest? Port { get; init; }
    internal string? SavedSmb { get; init; }
    internal long? SignInMs { get; init; }
    internal IReadOnlyList<DriveReport> Drives { get; init; } = [];
    internal bool Passed => Verified && Error == null && Folders?.Any(f => f.Error != null) != true;
}

internal sealed class ConnectionDiagnostics(string version)
{
    internal DateTimeOffset Started { get; } = DateTimeOffset.Now;
    internal Settings? Settings { get; set; }
    internal Dictionary<Host, HostTest> Results { get; } = [];
    internal int Passed => Results.Values.Count(r => r.Passed);

    internal string Format(string status, string? error = null)
    {
        var text = new StringBuilder();
        void Field(string label, string value, int indent = 0)
        {
            text.Append(' ', indent).Append(label.PadRight(21));
            text.AppendLine(value.ReplaceLineEndings(Environment.NewLine + new string(' ', indent + 21)));
        }
        void DestinationFields(Destination destination)
        {
            foreach (string ip in destination.Addresses) Field("IPv4 address", ip, 4);
            if (destination.Route != null) Field("Route", destination.Route, 4);
        }

        text.AppendLine("Clutch Cred Sync - Connection diagnostics");
        text.AppendLine("=========================================");
        Field("App version", version);
        Field("OS version", Environment.OSVersion.VersionString);
        Field("Started", Started.ToString("yyyy-MM-dd HH:mm:ss zzz"));
        Field("Finished", DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz"));
        Field("Run status", status);
        if (error != null) Field("Error", error);
        if (Settings == null) return text.ToString();
        Field("NetBIOS discovery", Settings.AllowNetBiosDiscovery ? "Allowed" : "Blocked");
        Field("Hosts configured", Settings.Hosts.Count.ToString());
        Field("Hosts passed", Passed.ToString());
        Field("Hosts failed", (Results.Count - Passed).ToString());
        Field("Hosts unfinished", (Settings.Hosts.Count - Results.Count).ToString());

        // Keep configuration order even when faster hosts finish first.
        foreach (var host in Settings.Hosts)
        {
            text.AppendLine().AppendLine("------------------------------------------------------------");
            Field("Host", host.Name);
            if (!Results.TryGetValue(host, out var result))
            {
                Field("Test result", "Unfinished");
                continue;
            }
            Field("Test result", result.Passed ? "Passed" : "Failed");
            Field("Test time (ms)", result.ElapsedMs.ToString());
            Field("LMHOSTS", host.UseLmhosts ? "Managed" : "Unmanaged");
            if (result.SavedSmb != null) Field("SMB credential", result.SavedSmb);
            Field("Switching", host.PreferPriority ? "Prefer highest priority" : "Keep working method");
            if (result.FailedOperation != null) Field("Failed operation", result.FailedOperation);
            if (result.WindowsError is int windowsError) Field("Windows error", windowsError.ToString());
            if (result.Error != null && !result.Verified)
                Field(result.Check == null ? "Service error" : "Verification error", result.Error);
            if (result.Check is { } check)
            {
                Field("Checked", check.Checked.ToString("yyyy-MM-dd HH:mm:ss zzz"));
                Field("Selected method", check.Selected?.Method.Label ?? "None");
                Field("Selection reason", check.Reason);
                if (check.ManagedEntry != null) Field("LMHOSTS file entry", check.ManagedEntry);
                Field(check.Selected?.IsFixedPin(host) == true ? "LMHOSTS pin" :
                    check.Selected?.Method.Kind == MethodKind.NetBios ? "NetBIOS and route" : "Name and route",
                    result.Verified ? "Verified" : check.Selected == null ? "Not tested" : "Failed");
                if (check.LastLive is { } live)
                {
                    text.AppendLine().AppendLine("  Last live check");
                    Field("Checked", live.Checked.ToString("yyyy-MM-dd HH:mm:ss zzz"), 4);
                    Field("Method", live.Selected?.Method.Label ?? "None", 4);
                    Field("Selection reason", live.Reason, 4);
                    if (live.Selected != null) DestinationFields(live.Selected.Destination);
                }
                else if (check.Attempts != null) Field("Last live check", "Unavailable");
                if (check.Attempts is { } attempts)
                {
                    int number = 0;
                    foreach (var attempt in attempts)
                    {
                        var method = host.Methods[attempt.Priority - 1];
                        text.AppendLine().AppendLine($"  Method check {++number}");
                        Field("Priority", attempt.Priority.ToString(), 4);
                        Field("Method", method.Kind == MethodKind.WireGuard ? "WireGuard" : method.Label, 4);
                        if (method.Kind == MethodKind.WireGuard) Field("Tunnel", method.Tunnel, 4);
                        if (method.Ip == "") Field("Lookup name", method.Lookup(host.Name), 4);
                        else Field("Configured IPv4", method.Ip, 4);
                        foreach (var ip in method.Allowed) Field("Allowed IPv4", ip, 4);
                        Field("Outcome", attempt.Outcome, 4);
                        if (attempt.Destination != null) DestinationFields(attempt.Destination);
                        if (attempt.Error != null) Field("Error", attempt.Error, 4);
                    }
                }
                else // An older service can still return plain text.
                    foreach (var detail in check.Details) Field("Service detail", detail, 4);
            }
            if (host.Shares.Count > 0 && result.Drives.Count == 0)
                Field("Desktop mapping", "No attempt recorded in this app session");
            foreach (var drive in result.Drives)
            {
                text.AppendLine().AppendLine("  Desktop drive mapping");
                Field("Drive", drive.Drive + ":", 4);
                Field("Path", drive.Path, 4);
                Field("Selected IPv4", drive.Ip, 4);
                Field("Started", drive.Started.ToString("yyyy-MM-dd HH:mm:ss zzz"), 4);
                Field("Elapsed (ms)", drive.ElapsedMs.ToString(), 4);
                Field("Prior mapping", drive.Mapping ?? "Unknown", 4);
                Field("Saved profile", drive.Profile ?? "Unknown", 4);
                Field("Mapping result", drive.Outcome, 4);
                if (drive.Operation != null) Field("Operation", drive.Operation, 4);
                if (drive.Code is int code) Field("Windows error", code.ToString(), 4);
                if (drive.Error != null) Field("Message", drive.Error, 4);
            }
            if (result.Port is { } port)
            {
                text.AppendLine().AppendLine("  Direct TCP test (no sign-in)");
                Field("IPv4 address", port.Ip, 4);
                Field("TCP port", "445", 4);
                Field("Connection", port.Outcome, 4);
                Field("Elapsed (ms)", port.ElapsedMs.ToString(), 4);
                if (port.Code is int code) Field("Socket error", code.ToString(), 4);
            }
            text.AppendLine().AppendLine("  Shared folders (separate test session)");
            if (host.Credential.Smb) Field("Sign-in target", $@"\\{host.Name}\IPC$", 4);
            Field("SMB sign-in", result.Smb, 4);
            if (result.SignInMs is long signInMs) Field("Sign-in time (ms)", signInMs.ToString(), 4);
            if (result.Error != null && result.Verified) Field("Error", result.Error, 4);
            foreach (var share in host.Shares)
            {
                var folder = result.Folders?.FirstOrDefault(f => f.Drive == share.Drive);
                text.AppendLine();
                Field("Drive", share.Drive + ":", 4);
                Field("Path", share.Remote(host.Name), 4);
                Field("Folder access", folder == null ? "Not tested" : folder.Error == null ? "Passed" : "Failed", 4);
                if (folder?.ElapsedMs is long ms) Field("Elapsed (ms)", ms.ToString(), 4);
                if (folder?.Code is int code) Field("Windows error", code.ToString(), 4);
                if (folder?.Error != null) Field("Error", folder.Error, 4);
            }
        }
        return text.ToString();
    }
}
