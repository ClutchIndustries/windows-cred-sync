using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace WindowsCredSync;

internal static class WindowsNetwork
{
    // Keep a terminating UTF-16 NUL for WNet, excluded from CredentialBlobSize.
    public static byte[] Protect(SecureString password)
    {
        if (password.Length is 0 or > 1280)
            throw new ArgumentException("Enter a password of up to 1,280 characters.");
        var buffer = new byte[2 * (password.Length + 1)];
        var pointer = Marshal.SecureStringToGlobalAllocUnicode(password);
        try
        {
            Marshal.Copy(pointer, buffer, 0, buffer.Length - 2);
            return ProtectedData.Protect(buffer, null, DataProtectionScope.CurrentUser);
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(pointer);
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static void WithPassword(UserCredential login, Action<nint, int> action)
    {
        var buffer = ProtectedData.Unprotect(login.ProtectedPassword, null, DataProtectionScope.CurrentUser);
        GCHandle pin = default;
        try
        {
            if (buffer.Length is < 4 or > 2562 || buffer.Length % 2 != 0 ||
                buffer[^1] != 0 || buffer[^2] != 0)
                throw new InvalidDataException("Please re-enter the saved password.");
            pin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            action(pin.AddrOfPinnedObject(), buffer.Length - 2);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            if (pin.IsAllocated) pin.Free();
        }
    }

    public static UserCredential SaveCredential(Host host, Login login, UserCredential value)
    {
        if (login.Service == Service.SMB) value = value.ForServer(host.Name);
        WithPassword(value, (password, size) =>
        {
            // Explorer looks up the server portion of a UNC path, independent of the share or drive.
            Credential credential = new()
            {
                Type = login.Service == Service.Generic ? 1 : 2, // Generic or domain password
                UserName = value.Username,
                CredentialBlob = password,
                CredentialBlobSize = size,
                Persist = 2 // CRED_PERSIST_LOCAL_MACHINE, scoped to this user
            };
            List<string> failures = [];
            foreach (var target in login.Targets(host))
            {
                credential.TargetName = target;
                if (!CredWriteW(ref credential, 0))
                {
                    var error = new Win32Exception(Marshal.GetLastWin32Error());
                    failures.Add($"{target} · {error.Message} ({error.NativeErrorCode})");
                }
            }
            if (failures.Count > 0)
                throw new IOException($"Windows Credential Manager could not save {string.Join(Environment.NewLine, failures)}.");
        });
        return value;
    }

    internal static List<(string Drive, string? Error)> TestFolders(
        Host host, string name, UserCredential saved, CancellationToken token)
    {
        List<(string Drive, string? Error)> folders = [];
        // Isolate the test from the desktop's existing connections. Creating a token
        // does not validate the password. Only the remote operation can do that.
        var account = saved.ForServer(host.Name);
        int separator = account.Username.IndexOf('\\');
        string? domain = separator < 0 ? null : account.Username[..separator];
        string user = account.Username[(separator + 1)..];
        WithPassword(account, (password, _) =>
        {
            token.ThrowIfCancellationRequested();
            const int newCredentials = 9, winnt50 = 3;
            if (!LogonUserW(user, domain, password, newCredentials, winnt50, out var identity))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (identity)
                WindowsIdentity.RunImpersonated(identity, () =>
                {
                    // A temporary session also tests sign-ins that have no drive letters.
                    var resource = new NetworkResource { RemoteName = $@"\\{name}\IPC$" };
                    const int temporary = 4;
                    int status = WNetAddConnection2W(ref resource, password, account.Username, temporary);
                    if (status != 0) throw new Win32Exception(status);
                    try
                    {
                        foreach (var share in host.Shares)
                        {
                            token.ThrowIfCancellationRequested();
                            string path = share.Remote(name);
                            try
                            {
                                CheckFolder(path);
                                folders.Add((share.Drive, null));
                            }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                            {
                                folders.Add((share.Drive, $"{path} · {ex.Message}"));
                            }
                        }
                    }
                    finally { WNetCancelConnection2W(resource.RemoteName, 0, false); }
                });
        });
        return folders;
    }

    // A connected drive can still be stale. Opening the folder also works for empty shares.
    private static void CheckFolder(string path)
    {
        using var entries = Directory.EnumerateFileSystemEntries(path).GetEnumerator();
        entries.MoveNext();
    }

    public static bool EnsureMapped(Host host, string name, Share share, UserCredential login)
    {
        string drive = share.Drive + ":";
        string remote = share.Remote(name);
        bool Matches(string path) => host.Endpoints.Any(e =>
            path.TrimEnd('\\').Equals(share.Remote(e.Name), StringComparison.OrdinalIgnoreCase));
        var current = new StringBuilder(32768);
        int length = current.Capacity;
        int result = WNetGetConnectionW(drive, current, ref length);
        const int unavailable = 1201, notConnected = 2250;
        if (result is not (0 or unavailable or notConnected))
            throw new Win32Exception(result);

        using var profile = Registry.CurrentUser.OpenSubKey(@"Network\" + share.Drive);
        var remembered = profile?.GetValue("RemotePath") as string;
        if (remembered != null && !Matches(remembered))
            throw new IOException($"{drive} is reserved for {remembered}. Choose another letter.");
        if (result != notConnected)
        {
            var existing = result == 0 ? current.ToString() : remembered;
            if (existing == null || !Matches(existing))
                throw new IOException($"{drive} already belongs to another connection.");
            if (result == 0 && existing.TrimEnd('\\').Equals(remote, StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    CheckFolder(drive + @"\");
                    return false;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Reconnect this managed drive using the saved sign-in.
                }
            }
        }

        WithPassword(login, (password, _) =>
        {
            if (result == 0)
            {
                // Preserve any existing profile and refuse to interrupt open files.
                int cancel = WNetCancelConnection2W(drive, 0, false);
                if (cancel != 0 && cancel != notConnected)
                    throw new Win32Exception(cancel);
            }
            var resource = new NetworkResource { Type = 1, LocalName = drive, RemoteName = remote };
            const int temporary = 4, updateProfile = 1;
            int status = WNetAddConnection2W(ref resource, password, login.Username,
                remembered == null ? temporary : updateProfile);
            if (status != 0) throw new Win32Exception(status);
        });
        return true;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Credential
    {
        public int Flags, Type;
        public string TargetName;
        public nint Comment;
        public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
        public int CredentialBlobSize;
        public nint CredentialBlob;
        public int Persist, AttributeCount;
        public nint Attributes, TargetAlias;
        public string UserName;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NetworkResource
    {
        public int Scope, Type, DisplayType, Usage;
        public string? LocalName;
        public string RemoteName;
        public nint Comment, Provider;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CredWriteW(ref Credential credential, int flags);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUserW(string user, string? domain, nint password,
        int logonType, int provider, out SafeAccessTokenHandle token);

    [DllImport("mpr.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WNetGetConnectionW(string drive, StringBuilder remote, ref int length);

    [DllImport("mpr.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WNetCancelConnection2W(string drive, int flags, bool force);

    [DllImport("mpr.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2W(ref NetworkResource resource, nint password, string? username, int flags);
}
