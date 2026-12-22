using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Win32;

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
        host.Endpoints.Select(e => Address(e.Name)).Distinct(StringComparer.OrdinalIgnoreCase);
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

public sealed class PinnedAddress
{
    public string Ip { get; set; } = "";
}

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
    [JsonIgnore]
    public ObservableCollection<PinnedAddress> Addresses { get; } = [];
    public string ExpectedIp
    {
        get => string.Join(", ", Addresses.Select(a => a.Ip));
        set
        {
            Addresses.Clear();
            if (string.IsNullOrWhiteSpace(value)) return;
            foreach (string item in value.Split(',', StringSplitOptions.TrimEntries))
                Addresses.Add(new() { Ip = item });
        }
    }
    [JsonPropertyName("CheckNetBios")]
    public bool ManageLmhosts { get; set; } = true;
    public string Tunnel { get; set; } = "";
    public bool StartTunnel { get; set; }

    internal void Validate()
    {
        Name = Name.Trim();
        Tunnel = Tunnel.Trim();
        if (Name.Length is 0 or > 253 || IPAddress.TryParse(Name, out _) ||
            Name.Split('.').Any(label => !Regex.IsMatch(label, @"^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$")))
            throw new InvalidDataException("Enter a valid computer name for each connection.");
        if (ManageLmhosts && Addresses.Count > 0 && (Name.Length > 15 || Name.Contains('.')))
            throw new InvalidDataException($"LMHOSTS requires a short name of up to 15 characters. For {Name}, clear the LMHOSTS option.");
        HashSet<string> seen = [];
        foreach (var address in Addresses)
        {
            address.Ip = address.Ip.Trim();
            if (!Lmhosts.IsAddress(address.Ip))
                throw new InvalidDataException($"Enter a valid IPv4 address for {Name} or remove the row.");
            if (!seen.Add(address.Ip))
                throw new InvalidDataException($"{address.Ip} is listed twice for {Name}.");
        }
        if (Tunnel.Length > 0 && !Regex.IsMatch(Tunnel, @"^[a-zA-Z0-9_=+.-]{1,32}$"))
            throw new InvalidDataException($"Check the WireGuard tunnel name for {Name}.");
    }
}

// Keep the primary connection at the original location in saved configurations.
public sealed class Host : HostEndpoint, IJsonOnDeserialized
{
    public ObservableCollection<HostEndpoint> Alternatives { get; set; } = [];
    internal IEnumerable<HostEndpoint> Endpoints => Alternatives.Prepend(this);
    public ObservableCollection<Login> Logins { get; set; } = [];
    public ObservableCollection<Share> Shares { get; set; } = [];

    void IJsonOnDeserialized.OnDeserialized()
    {
        foreach (var login in Logins.Where(l => l == null || !Enum.IsDefined(l.Service)).ToArray())
            Logins.Remove(login);
    }
}

public sealed class Settings
{
    public bool StartAtLogon { get; set; } = true;
    public ObservableCollection<Host> Hosts { get; set; } = [];

    public void Validate()
    {
        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> drives = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> targets = new(StringComparer.OrdinalIgnoreCase);
        foreach (var host in Hosts)
        {
            foreach (var endpoint in host.Endpoints)
            {
                endpoint.Validate();
                if (!names.Add(endpoint.Name))
                    throw new InvalidDataException($"{endpoint.Name} is listed twice.");
            }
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
    private const string Key = @"SOFTWARE\Clutch Industries\Windows Cred Sync";

    public static Settings Read()
    {
        using var key = Registry.LocalMachine.OpenSubKey(Key);
        if (key?.GetValue("Configuration") is not string json) return new();
        var settings = JsonSerializer.Deserialize<Settings>(json) ?? throw new InvalidDataException("Empty machine configuration.");
        settings.Validate();
        return settings;
    }

    public static void Save(Settings settings)
    {
        settings.Validate();
        using var key = Registry.LocalMachine.CreateSubKey(Key);
        key.SetValue("Configuration", JsonSerializer.Serialize(settings), RegistryValueKind.String);
    }
}
