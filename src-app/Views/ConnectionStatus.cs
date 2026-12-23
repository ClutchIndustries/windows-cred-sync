namespace WindowsCredSync;

internal sealed record ConnectionStatus(Host Host, HostResult? Result, bool HasSmbCredential = false)
{
    public record Field(string Label, string Value);

    private Selection? Selected => Result?.Check.Selected;
    public string Name => Host.Name;
    public string State => Result switch
    {
        null => "Checking",
        { CheckingDrives: true } => "Checking drives",
        { Available: false } => "Unavailable",
        { Success: false } => "Needs attention",
        _ => "Ready"
    };
    public bool Failed => Result is { Success: false, CheckingDrives: false };
    public bool Ready => Result is { Success: true };
    public string Method => Selected == null
        ? Result == null ? "Checking configured methods…" : "No active method. Sync will retry automatically."
        : $"Using {Selected.Method.Label}";
    public string LastCheck => Result == null ? "" : $"Checked {Result.Check.Checked.LocalDateTime:T}";

    public IEnumerable<Field> Fields
    {
        get
        {
            if (Selected is { } selected)
            {
                yield return new("Destination", $"{string.Join(", ", selected.Destination.Addresses)} via {selected.Destination.Route}");
                var check = Result!.Check;
                yield return new("Selection", check.Reason);
                if (check.Details.Length > 1)
                    yield return new("Earlier checks", string.Join(Environment.NewLine, check.Details[..^1]));
            }
            var methods = Host.Methods.Select(m =>
            {
                string target = m.Ip != "" ? m.Ip : m.Alias;
                string label = target == "" ? m.Label : $"{m.Label} ({target})";
                if (!m.Enabled) return $"{label} - disabled";
                return Host.Allows(m) ? label : $"{label} - blocked by admin";
            });
            yield return new("Priority", Host.Methods.Count == 0 ? "No methods configured" : string.Join("  →  ", methods));
            yield return new("Switching", Host.PreferPriority
                ? "Switch as soon as a higher priority method is available"
                : "Keep the current method until it fails");
            yield return new("Name resolution", Host.UseLmhosts ? "Managed LMHOSTS entry" : "Unmanaged");
            if (Host.Credential.Configured)
                yield return new(Host.CredentialName, Host.Credential.Description);
            if (Host.Shares.Count > 0)
                yield return new("Network drives", HasSmbCredential
                    ? string.Join(Environment.NewLine, Host.Shares.Select(s => $"{s.Drive}:  →  {s.Remote(Host.Name)}"))
                    : $"Disabled until you save {Host.CredentialName}.");
            if (Result is { Messages.Length: > 0 })
                yield return new("Sync results", string.Join(Environment.NewLine, Result.Messages));
            if (Result is { Available: false })
                yield return new("Check results", string.Join(Environment.NewLine, Result.Check.Details.DefaultIfEmpty(Result.Check.Reason)));
        }
    }
}
