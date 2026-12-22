using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WindowsCredSync;

[JsonConverter(typeof(JsonStringEnumConverter<Service>))]
public enum Service { SMB, SQL, RDP, Windows, Generic }

public sealed record Login(Service Service, string Target, string Username, byte[] ProtectedPassword)
{
    public string Address(string host) => Service switch
    {
        Service.SMB => host,
        Service.SQL => $"{host}:{Target}",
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

public sealed class Host : INotifyPropertyChanged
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
    public string ExpectedIp { get; set; } = "";
    public bool CheckNetBios { get; set; } = true;
    public string Tunnel { get; set; } = "";
    public bool StartTunnel { get; set; }
    public ObservableCollection<Login> Logins { get; set; } = [];
    public ObservableCollection<Share> Shares { get; set; } = [];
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
            host.Name = host.Name.Trim();
            host.ExpectedIp = host.ExpectedIp.Trim();
            host.Tunnel = host.Tunnel.Trim();
            if (host.Name.Length is 0 or > 253 || IPAddress.TryParse(host.Name, out _) ||
                host.Name.Split('.').Any(label => !Regex.IsMatch(label, @"^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$")))
                throw new InvalidDataException("Enter a valid computer name for each host.");
            if (!names.Add(host.Name))
                throw new InvalidDataException($"{host.Name} is listed twice.");
            if (host.CheckNetBios && (host.Name.Length > 15 || host.Name.Contains('.')))
                throw new InvalidDataException($"{host.Name} needs a NetBIOS name of up to 15 characters. For DNS names, clear the NetBIOS option.");
            if (!IPAddress.TryParse(host.ExpectedIp, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork ||
                ip.ToString() != host.ExpectedIp || ip.Equals(IPAddress.Any))
                throw new InvalidDataException($"Enter the expected IPv4 address for {host.Name}.");
            if (host.Tunnel.Length > 0 && !Regex.IsMatch(host.Tunnel, @"^[a-zA-Z0-9_=+.-]{1,32}$"))
                throw new InvalidDataException($"Check the WireGuard tunnel name for {host.Name}.");
            foreach (var login in host.Logins)
            {
                string address = login.Address(host.Name);
                if (!Enum.IsDefined(login.Service) || string.IsNullOrWhiteSpace(login.Username) ||
                    login.Username.Length > 513 || login.ProtectedPassword.Length == 0 ||
                    string.IsNullOrWhiteSpace(address) || address.Any(char.IsControl) || address.Contains('*') ||
                    (login.Service != Service.Generic && address.Length > 337))
                    throw new InvalidDataException($"Check the credential for {host.Name}. Wildcards are not supported.");
                if (login.Service == Service.SQL && (!ushort.TryParse(login.Target, out var port) || port == 0 || port.ToString() != login.Target))
                    throw new InvalidDataException($"Enter a SQL port from 1 through 65535 for {host.Name}.");
                if (!targets.Add($"{login.Service == Service.Generic}/{address}"))
                    throw new InvalidDataException($"Multiple credentials would overwrite {address}.");
            }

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
    private static readonly string Folder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ClutchFrontier", "WindowsCredSync");
    internal static readonly string FileName = Path.Combine(Folder, "config.dat");
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string AppName = "WindowsCredSync";
    private static string StartupCommand => $"\"{Environment.ProcessPath}\" --logon";

    public static void RegisterStartupEntry()
    {
        if (!Read().StartAtLogon)
        {
            RemoveStartupEntry();
            return;
        }
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        key.SetValue(AppName, StartupCommand);
    }

    public static void RemoveStartupEntry()
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true);
        if (key?.GetValue(AppName) is string command && command.Equals(StartupCommand, StringComparison.OrdinalIgnoreCase))
            key.DeleteValue(AppName, false);
    }

    public static Settings Read()
    {
        byte[] data;
        try { data = File.ReadAllBytes(FileName); }
        catch (FileNotFoundException) { return new(); }
        catch (DirectoryNotFoundException) { return new(); }
        var json = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
        try
        {
            var settings = JsonSerializer.Deserialize<Settings>(json)
                ?? throw new InvalidDataException("Empty configuration.");
            settings.Validate();
            return settings;
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public static void Save(Settings settings)
    {
        settings.Validate();
        Directory.CreateDirectory(Folder);
        var temp = Path.Combine(Folder, Path.GetRandomFileName());
        try
        {
            var json = JsonSerializer.SerializeToUtf8Bytes(settings);
            try
            {
                File.WriteAllBytes(temp, ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser));
            }
            finally { CryptographicOperations.ZeroMemory(json); }
            using var key = Registry.CurrentUser.CreateSubKey(RunKey);
            var previous = key.GetValue(AppName);
            if (settings.StartAtLogon)
                key.SetValue(AppName, StartupCommand);
            else
                key.DeleteValue(AppName, false);
            try { File.Move(temp, FileName, true); }
            catch
            {
                if (previous is null) key.DeleteValue(AppName, false);
                else key.SetValue(AppName, previous);
                throw;
            }
        }
        finally { File.Delete(temp); }
    }
}
