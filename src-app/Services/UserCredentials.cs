using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace WindowsCredSync;

internal sealed record CredentialFailure(CredentialUse Uses, string Message);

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

    // A missing key still needs a decision. A saved null is an explicit skip.
    private readonly Dictionary<string, UserCredential?> _values;
    // The sign-in prompts and the following sync share one snapshot.
    private readonly HashSet<string> _justWritten = new(StringComparer.OrdinalIgnoreCase);
    internal UserCredentials(Dictionary<string, UserCredential?> values) =>
        _values = new(values, StringComparer.OrdinalIgnoreCase);
    public bool Decided(string key) => _values.ContainsKey(key);
    public UserCredential? Get(string key) =>
        _values.GetValueOrDefault(key) is { ProtectedPassword.Length: > 0 } value && !string.IsNullOrWhiteSpace(value.Username)
            ? value : null;

    public static UserCredentials Read()
    {
        if (!File.Exists(FileName)) return new([]);

        var json = ProtectedData.Unprotect(File.ReadAllBytes(FileName), null, DataProtectionScope.CurrentUser);
        try
        {
            var values = JsonSerializer.Deserialize<Dictionary<string, UserCredential?>>(json)
                ?? throw new InvalidDataException("Empty configuration.");
            foreach (var key in values.Keys.ToArray())
                if (key.Split('/', 2) is not [_, var id] || !Login.ValidId(id))
                    values.Remove(key);
            return new(values);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public CredentialFailure? RefreshWindows(Host host, Login login)
    {
        string key = login.Key(host.Name);
        if (_justWritten.Contains(key)) return null;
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
            try
            {
                if (WindowsNetwork.SaveCredential(host, login, value) is { } failure) return failure.Message;
                _justWritten.Add(key);
            }
            catch (Exception ex) { return ex.Message; }
        }
        return null;
    }
}
