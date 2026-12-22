using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

[JsonConverter(typeof(ServiceConverter))]
public enum Service { SMB = 0, RDP = 2, Windows = 3, Generic = 4 }

internal sealed class ServiceConverter : JsonConverter<Service>
{
    public override Service Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.String && reader.GetString() is string name &&
            Enum.TryParse<Service>(name, true, out var service) &&
            name.Equals(Enum.GetName(service), StringComparison.OrdinalIgnoreCase)) return service;
        if (reader.TokenType == JsonTokenType.Number && reader.TryGetInt32(out var id)) return (Service)id;
        reader.Skip();
        return (Service)(-1);
    }

    public override void Write(Utf8JsonWriter writer, Service value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.ToString());
}

public sealed record Login(Service Service, string Target)
{
    internal string Label => Service switch
    {
        Service.SMB => "Shared folders",
        Service.RDP => "Remote Desktop",
        Service.Windows => $"Windows · {Target}",
        _ => $"App · {Target}"
    };

    public string Key(string host) => $"{host}/{Service}/{Address(host)}";
    public IEnumerable<string> Targets(Host host) =>
        host.Names.Select(Address).Distinct(StringComparer.OrdinalIgnoreCase);
    public string Address(string host) => Service switch
    {
        Service.SMB => host,
        Service.RDP => $"TERMSRV/{host}",
        _ => Target
    };
}

public sealed class Share
{
    public string Drive { get; set; } = "";
    public string Path { get; set; } = "";
    public string Remote(string host) => $@"\\{host}\{Path}";
}

// The pre-methods format stored its first endpoint directly on the host.
public class HostEndpoint : INotifyPropertyChanged
{
    public string Name
    {
        get;
        set
        {
            field = value;
            PropertyChanged?.Invoke(this, new(nameof(Name)));
        }
    } = "";
    public event PropertyChangedEventHandler? PropertyChanged;
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ExpectedIp { get; set; }
    [JsonPropertyName("CheckNetBios")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ManageLmhosts { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Tunnel { get; set; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool StartTunnel { get; set; }

    internal static void ValidateName(string name)
    {
        if (name.Length is 0 or > 253 || IPAddress.TryParse(name, out _) ||
            name.Split('.').Any(label => !Regex.IsMatch(label, @"^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$")))
            throw new InvalidDataException("Enter a valid computer name for each connection.");
    }
}

public sealed class Host : HostEndpoint, IJsonOnDeserialized, IJsonOnDeserializing
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public HostEndpoint[]? Alternatives { get; set; }
    public ObservableCollection<ConnectionMethod> Methods { get; set; } = [new()];
    public bool PreferPriority { get; set; }
    public bool UseHosts { get; set; } = true;
    public bool UseLmhosts { get; set; }
    public bool RequireSmb { get; set; }
    public string SqlInstance { get; set; } = "";
    public string SqlPort { get; set; } = "";
    // Snapshot the machine policy when reading settings. Changing it invalidates old pipe requests.
    internal bool AllowNetBiosDiscovery { get; set; } = true;
    internal bool Allows(ConnectionMethod method) =>
        method.Enabled && (AllowNetBiosDiscovery || method.Kind != MethodKind.NetBios);
    internal string Revision => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(new { Host = this, AllowNetBiosDiscovery })));
    internal IEnumerable<string> Names => Methods.Select(m => m.Lookup(Name)).Prepend(Name)
        .Distinct(StringComparer.OrdinalIgnoreCase);
    public ObservableCollection<Login> Logins { get; set; } = [];
    public ObservableCollection<Share> Shares { get; set; } = [];

    void IJsonOnDeserializing.OnDeserializing() => Methods = null!;

    void IJsonOnDeserialized.OnDeserialized()
    {
        foreach (var login in Logins.Where(l => l == null || !Enum.IsDefined(l.Service)).ToArray())
            Logins.Remove(login);
        if (Methods != null) return;
        Methods = [];
        UseHosts = Alternatives is { Length: > 0 };
        PreferPriority = true;
        foreach (var old in (Alternatives ?? []).Prepend(this))
        {
            bool pinned = old.ManageLmhosts != false && !string.IsNullOrWhiteSpace(old.ExpectedIp);
            UseLmhosts |= pinned && old == this;
            UseHosts |= pinned;
            string tunnel = old.Tunnel?.Trim() ?? "";
            string[] ips = pinned ? old.ExpectedIp!.Split(',', StringSplitOptions.TrimEntries) : [""];
            foreach (string ip in ips)
                Methods.Add(new()
                {
                    Kind = tunnel != "" ? MethodKind.WireGuard : pinned ? MethodKind.Direct : MethodKind.Windows,
                    Alias = old == this ? "" : old.Name.Trim(),
                    Ip = ip, AllowedIps = pinned ? "" : old.ExpectedIp ?? "",
                    Tunnel = tunnel, StartTunnel = old.StartTunnel
                });
        }
        Alternatives = null;
        ExpectedIp = Tunnel = null;
        ManageLmhosts = null;
        StartTunnel = false;
    }
}

public sealed class Settings : INotifyPropertyChanged
{
    public bool StartAtLogon { get; set; } = true;
    public bool AllowNetBiosDiscovery
    {
        get;
        set
        {
            field = value;
            PropertyChanged?.Invoke(this, new(nameof(AllowNetBiosDiscovery)));
        }
    } = true;
    public event PropertyChangedEventHandler? PropertyChanged;
    public ObservableCollection<Host> Hosts { get; set; } = [];

    public void Validate()
    {
        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> drives = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> targets = new(StringComparer.OrdinalIgnoreCase);
        foreach (var host in Hosts)
        {
            host.AllowNetBiosDiscovery = AllowNetBiosDiscovery;
            host.Name = host.Name.Trim();
            HostEndpoint.ValidateName(host.Name);
            if (host.UseLmhosts && (host.Name.Length > 15 || host.Name.Contains('.')))
                throw new InvalidDataException($"LMHOSTS requires a short name of up to 15 characters for {host.Name}.");
            host.SqlInstance = host.SqlInstance.Trim();
            host.SqlPort = host.SqlPort.Trim();
            if (host.SqlInstance != "" && (!Regex.IsMatch(host.SqlInstance, @"^[a-zA-Z0-9_$#-]{1,16}$") || host.SqlPort != "") ||
                host.SqlPort != "" && (!ushort.TryParse(host.SqlPort, out var port) || port == 0))
                throw new InvalidDataException($"Enter either a SQL instance name or a TCP port from 1 to 65535 for {host.Name}.");
            foreach (var method in host.Methods) method.Validate(host.Name);
            foreach (var name in host.Names)
                if (!names.Add(name)) throw new InvalidDataException($"{name} is used by multiple hosts.");
            foreach (var login in host.Logins)
            {
                string address = login.Address(host.Name);
                if (!Enum.IsDefined(login.Service) ||
                    string.IsNullOrWhiteSpace(address) || address.Any(char.IsControl) || address.Contains('*') ||
                    (login.Service != Service.Generic && address.Length > 337))
                    throw new InvalidDataException($"Check the credential for {host.Name}. Wildcards are not supported.");
                foreach (var target in login.Targets(host))
                    if (!targets.Add($"{login.Service == Service.Generic}/{target}"))
                        throw new InvalidDataException($"Multiple credentials would overwrite {target}.");
            }

            if (host.Shares.Count > 0 && !host.Logins.Any(l => l.Service == Service.SMB))
                throw new InvalidDataException($"Add an SMB credential requirement for the drives on {host.Name}.");
            foreach (var share in host.Shares)
            {
                share.Drive = share.Drive.Trim().TrimEnd(':').ToUpperInvariant();
                share.Path = share.Path.Trim().TrimEnd('\\');
                if (share.Drive.Length != 1 || !char.IsAsciiLetter(share.Drive[0]))
                    throw new InvalidDataException($"Choose a drive letter for each share on {host.Name}.");
                if (!drives.Add(share.Drive))
                    throw new InvalidDataException($"{share.Drive}: is assigned more than once.");
                if (share.Path.Split('\\').Any(p => string.IsNullOrWhiteSpace(p) || p.EndsWith('.') ||
                    p.EndsWith(' ') || p.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0))
                    throw new InvalidDataException($"Enter a relative share path for {share.Drive}: such as Data or Data\\Reports.");
            }
        }
    }
}

internal static class SettingsStore
{
    private static readonly string VendorFolder = Path.GetFullPath("ClutchFrontier",
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
    private static readonly string Folder = Path.Combine(VendorFolder, "WindowsCredSync");
    private static readonly string FileName = Path.Combine(Folder, "settings.json");
    internal static DateTime Modified => File.GetLastWriteTimeUtc(FileName);

    private static bool IsTrusted(IdentityReference? identity) => identity is SecurityIdentifier sid &&
        (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) || sid.IsWellKnown(WellKnownSidType.LocalSystemSid));

    // The service trusts this file for LMHOSTS policy. A standard user could have
    // created the directories in ProgramData before the first admin save.
    private static void CheckAccess(string path, FileSystemSecurity security)
    {
        var allowed = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        if (path == VendorFolder) allowed |= FileSystemRights.CreateDirectories | FileSystemRights.CreateFiles;
        if (!IsTrusted(security.GetOwner(typeof(SecurityIdentifier))))
            throw new UnauthorizedAccessException($"Administrators or SYSTEM must own {path}.");
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && !IsTrusted(rule.IdentityReference) &&
                !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) && (rule.FileSystemRights & ~allowed) != 0)
                throw new UnauthorizedAccessException($"Unsafe write permissions on {path}.");
    }

    private static void CheckFolder(string path)
    {
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidDataException($"Cannot use a linked settings directory: {path}");
        CheckAccess(path, new DirectoryInfo(path).GetAccessControl());
    }

    public static Settings Read()
    {
        try
        {
            CheckFolder(VendorFolder);
            CheckFolder(Folder);
            if (File.GetAttributes(FileName).HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("Cannot use a linked machine settings file.");
            using var file = File.Open(FileName, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            CheckAccess(FileName, file.GetAccessControl());
            var settings = JsonSerializer.Deserialize<Settings>(file) ?? throw new InvalidDataException("Empty machine configuration.");
            settings.Validate();
            return settings;
        }
        catch (FileNotFoundException) { return new(); }
        catch (DirectoryNotFoundException) { return new(); }
    }

    public static void Save(Settings settings)
    {
        settings.Validate();
        var security = new DirectorySecurity();
        // Administrators and SYSTEM have full control. Users can read and traverse.
        security.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FRFX;;;BU)");
        foreach (var path in new[] { VendorFolder, Folder })
        {
            new DirectoryInfo(path).Create(security);
            CheckFolder(path);
        }

        var fileSecurity = new FileSecurity();
        fileSecurity.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)");
        var temp = new FileInfo(Path.Combine(Folder, Path.GetRandomFileName()));
        try
        {
            using (var file = temp.Create(FileMode.CreateNew, FileSystemRights.Write | FileSystemRights.Synchronize,
                FileShare.None, 4096, FileOptions.None, fileSecurity))
                JsonSerializer.Serialize(file, settings);
            File.Move(temp.FullName, FileName, overwrite: true);
        }
        finally { temp.Delete(); }
    }
}
