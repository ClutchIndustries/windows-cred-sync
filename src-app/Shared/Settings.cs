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

[Flags]
[JsonConverter(typeof(JsonStringEnumConverter<CredentialUse>))]
public enum CredentialUse { None = 0, SMB = 1, RDP = 2, Windows = 4, Generic = 8 }

public sealed record Login(string Id, string Name, CredentialUse Uses, string WindowsTarget = "", string GenericTarget = "")
{
    public string Key(string host) => $"{host}/{Id}";
    public bool Includes(CredentialUse use) => Uses.HasFlag(use);
    internal static bool ValidId(string? id) => Guid.TryParseExact(id, "N", out _) ||
        id?.Split('/', 2) is ["SMB" or "RDP" or "Windows" or "Generic", { Length: > 0 }];

    [JsonIgnore]
    public string Description
    {
        get
        {
            List<string> uses = [];
            if (Includes(CredentialUse.SMB)) uses.Add("SMB");
            if (Includes(CredentialUse.RDP)) uses.Add("Remote Desktop");
            if (Includes(CredentialUse.Windows)) uses.Add($"Windows · {WindowsTarget}");
            if (Includes(CredentialUse.Generic)) uses.Add($"Generic · {GenericTarget}");
            return string.Join(", ", uses);
        }
    }

    internal IEnumerable<(CredentialUse Use, string Address)> Targets(Host host)
    {
        if (Includes(CredentialUse.SMB))
            foreach (string name in host.Names) yield return (CredentialUse.SMB, name);
        if (Includes(CredentialUse.RDP))
            foreach (string name in host.Names) yield return (CredentialUse.RDP, $"TERMSRV/{name}");
        if (Includes(CredentialUse.Windows)) yield return (CredentialUse.Windows, WindowsTarget);
        if (Includes(CredentialUse.Generic)) yield return (CredentialUse.Generic, GenericTarget);
    }

    internal void Validate()
    {
        if (!ValidId(Id)) throw new InvalidDataException($"Invalid credential ID for {Name}.");
        if (string.IsNullOrWhiteSpace(Name) || Name.Any(char.IsControl))
            throw new InvalidDataException("Enter a name for each credential.");
        const CredentialUse supported = CredentialUse.SMB | CredentialUse.RDP | CredentialUse.Windows | CredentialUse.Generic;
        if (Uses == CredentialUse.None || (Uses & ~supported) != 0)
            throw new InvalidDataException($"Choose at least one use for {Name}.");
        if (Includes(CredentialUse.Windows)) ValidateTarget(WindowsTarget, 337);
        if (Includes(CredentialUse.Generic)) ValidateTarget(GenericTarget, 32767);

        void ValidateTarget(string target, int limit)
        {
            if (string.IsNullOrWhiteSpace(target) || target.Any(char.IsControl) || target.Contains('*') || target.Length > limit)
                throw new InvalidDataException($"Enter an exact credential target for {Name} (up to {limit} characters, no wildcards).");
        }
    }

    // Preserve the key used by existing users, including skipped sign-ins.
    [JsonInclude, JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    internal JsonElement Service { get; init; }
    [JsonInclude, JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    internal string? Target { get; init; }

    internal Login? Migrate(string host)
    {
        if (Service.ValueKind == JsonValueKind.Undefined) return this;
        return Service.ToString().ToUpperInvariant() switch
        {
            "SMB" or "0" => new($"SMB/{host}", "Shared folders", CredentialUse.SMB),
            "RDP" or "2" => new($"RDP/TERMSRV/{host}", "Remote Desktop", CredentialUse.RDP),
            "WINDOWS" or "3" => new($"Windows/{Target}", $"Windows · {Target}", CredentialUse.Windows, Target ?? ""),
            "GENERIC" or "4" => new($"Generic/{Target}", $"App · {Target}", CredentialUse.Generic, GenericTarget: Target ?? ""),
            _ => null
        };
    }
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

// Do not silently grant local broadcast trust to a retired Windows resolver method.
internal sealed class MethodsConverter : JsonConverter<ObservableCollection<ConnectionMethod>>
{
    public override ObservableCollection<ConnectionMethod> Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        using var array = JsonDocument.ParseValue(ref reader);
        ObservableCollection<ConnectionMethod> methods = [];
        foreach (var item in array.RootElement.EnumerateArray())
        {
            if (item.TryGetProperty("Kind", out var kind) &&
                (kind.ToString().Equals("Windows", StringComparison.OrdinalIgnoreCase) || kind.ToString() == "4")) continue;
            methods.Add(item.Deserialize<ConnectionMethod>(options)!);
        }
        return methods;
    }

    public override void Write(Utf8JsonWriter writer, ObservableCollection<ConnectionMethod> methods, JsonSerializerOptions options) =>
        JsonSerializer.Serialize(writer, methods, options);
}

public sealed class Host : HostEndpoint, IJsonOnDeserialized, IJsonOnDeserializing
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public HostEndpoint[]? Alternatives { get; set; }
    [JsonConverter(typeof(MethodsConverter))]
    public ObservableCollection<ConnectionMethod> Methods { get; set; } = [new()];
    public bool PreferPriority { get; set; }
    public bool UseLmhosts { get; set; } = true;
    // Snapshot the machine policy when reading settings. Changing it invalidates old pipe requests.
    internal bool AllowNetBiosDiscovery { get; set; } = true;
    internal bool Allows(ConnectionMethod method) =>
        method.Enabled && (AllowNetBiosDiscovery || method.Kind != MethodKind.NetBios);
    internal string Revision => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(new { Host = this, AllowNetBiosDiscovery })));
    internal IEnumerable<string> Names => Methods.Select(m => m.Lookup(Name)).Prepend(Name)
        .Distinct(StringComparer.OrdinalIgnoreCase);
    public ObservableCollection<Login> Logins { get; set; } = [];
    internal Login? SmbLogin => Logins.FirstOrDefault(l => l.Includes(CredentialUse.SMB));
    public ObservableCollection<Share> Shares { get; set; } = [];

    void IJsonOnDeserializing.OnDeserializing() => Methods = null!;

    void IJsonOnDeserialized.OnDeserialized()
    {
        Logins = [.. Logins.Select(login => login?.Migrate(Name.Trim())).OfType<Login>()];
        if (Methods != null) return;
        Methods = [];
        UseLmhosts = false;
        PreferPriority = true;
        foreach (var old in (Alternatives ?? []).Prepend(this))
        {
            bool pinned = old.ManageLmhosts != false && !string.IsNullOrWhiteSpace(old.ExpectedIp);
            UseLmhosts |= pinned && old == this;
            string tunnel = old.Tunnel?.Trim() ?? "";
            if (tunnel == "" && !pinned) continue;
            string[] ips = pinned ? old.ExpectedIp!.Split(',', StringSplitOptions.TrimEntries) : [""];
            foreach (string ip in ips)
                Methods.Add(new()
                {
                    Kind = tunnel != "" ? MethodKind.WireGuard : MethodKind.Direct,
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
            foreach (var method in host.Methods) method.Validate(host.Name);
            foreach (var name in host.Names)
                if (!names.Add(name)) throw new InvalidDataException($"{name} is used by multiple hosts.");
            HashSet<string> ids = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> labels = new(StringComparer.OrdinalIgnoreCase);
            foreach (var login in host.Logins)
            {
                login.Validate();
                if (!ids.Add(login.Id) || !labels.Add(login.Name.Trim()))
                    throw new InvalidDataException($"Each credential on {host.Name} needs a unique name and ID.");
                foreach (var (use, address) in login.Targets(host))
                    if (!targets.Add($"{use == CredentialUse.Generic}/{address}"))
                        throw new InvalidDataException($"Multiple credential uses would overwrite {address}.");
            }

            if (host.Shares.Count > 0 && host.SmbLogin == null)
                throw new InvalidDataException($"Enable SMB on a credential for the drives on {host.Name}.");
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
