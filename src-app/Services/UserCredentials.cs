using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace WindowsCredSync;

internal sealed record UserCredential(string Username, byte[] ProtectedPassword)
{
    // A bare network user is a local account on the primary server, even through a VPN alias.
    internal UserCredential ForServer(string server) =>
        Username.Contains('\\') || Username.Contains('@')
            ? this : this with { Username = $@"{server.Split('.')[0]}\{Username}" };
}

internal sealed class UserCredentials
{
    private static readonly string Folder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ClutchFrontier", "WindowsCredSync");
    private static readonly string FileName = Path.Combine(Folder, "credentials.dat");
    internal static readonly string LegacyFile = Path.Combine(Folder, "config.dat");

    // A missing key still needs a decision. A saved null is an explicit skip.
    private readonly Dictionary<string, UserCredential?> _values;
    // The sign-in prompts and the following sync share one snapshot.
    private readonly Dictionary<string, UserCredential> _justWritten = new(StringComparer.OrdinalIgnoreCase);
    internal UserCredentials(Dictionary<string, UserCredential?> values) =>
        _values = new(values, StringComparer.OrdinalIgnoreCase);
    public bool Decided(string key) => _values.ContainsKey(key);
    public UserCredential? Get(string key) => _values.GetValueOrDefault(key);

    private sealed record LegacyLogin(Service Service, string Target, string Username, byte[] ProtectedPassword);
    private sealed record LegacyHost(string Name, LegacyLogin[] Logins);
    private sealed record LegacySettings(LegacyHost[] Hosts);

    private static T Decrypt<T>(string path)
    {
        var json = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        try { return JsonSerializer.Deserialize<T>(json) ?? throw new InvalidDataException("Empty configuration."); }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public static Settings ImportLayout()
    {
        var settings = Decrypt<Settings>(LegacyFile);
        foreach (var host in settings.Hosts)
            if (host.Shares.Count > 0 && !host.Logins.Any(l => l.Service == Service.SMB))
                host.Logins.Add(new(Service.SMB, ""));
        return settings;
    }

    public static UserCredentials Read()
    {
        if (File.Exists(FileName))
        {
            var values = Decrypt<Dictionary<string, UserCredential?>>(FileName);
            foreach (var key in values.Keys.ToArray())
                if (key.Split('/', 3) is not [_, var service, _] || !Enum.IsDefined(typeof(Service), service))
                    values.Remove(key);
            return new(values);
        }
        var result = new UserCredentials([]);
        if (File.Exists(LegacyFile))
        {
            foreach (var host in Decrypt<LegacySettings>(LegacyFile).Hosts)
                foreach (var login in host.Logins.Where(l => Enum.IsDefined(l.Service)))
                    result._values.Add(new Login(login.Service, login.Target).Key(host.Name),
                        new(login.Username, login.ProtectedPassword));
        }
        return result;
    }

    public UserCredential? RefreshWindows(Host host, Login login)
    {
        string key = login.Key(host.Name);
        if (_justWritten.TryGetValue(key, out var written)) return written;
        return Get(key) is { } value ? WindowsNetwork.SaveCredential(host, login, value) : null;
    }

    public string? Save(Host host, Login login, UserCredential? value)
    {
        string key = login.Key(host.Name);
        Directory.CreateDirectory(Folder);
        var temp = Path.Combine(Folder, Path.GetRandomFileName());
        var updated = new Dictionary<string, UserCredential?>(_values, _values.Comparer) { [key] = value };
        var json = JsonSerializer.SerializeToUtf8Bytes(updated);
        try
        {
            File.WriteAllBytes(temp, ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser));
            File.Move(temp, FileName, true);
            _values[key] = value;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
            File.Delete(temp);
        }
        _justWritten.Remove(key);
        if (value != null)
        {
            try { _justWritten[key] = WindowsNetwork.SaveCredential(host, login, value); }
            catch (Exception ex) { return ex.Message; }
        }
        return null;
    }
}
