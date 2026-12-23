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

    public static CredentialFailure? SaveCredential(Host host, UserCredential value)
    {
        List<string> failures = [];
        CredentialUse failed = CredentialUse.None;
        WithPassword(value, (password, size) =>
        {
            // Explorer looks up the server portion of a UNC path, independent of the share or drive.
            Credential credential = new()
            {
                CredentialBlob = password,
                CredentialBlobSize = size,
                Persist = 2 // CRED_PERSIST_LOCAL_MACHINE, scoped to this user
            };
            foreach (var (use, address) in host.Credential.Targets(host))
            {
                credential.Type = use == CredentialUse.Generic ? 1 : 2; // Generic or domain password
                credential.UserName = use == CredentialUse.SMB ? value.ForServer(host.Name).Username : value.Username;
                credential.TargetName = address;
                if (!CredWriteW(ref credential, 0))
                {
                    var error = new Win32Exception(Marshal.GetLastWin32Error());
                    failed |= use;
                    failures.Add($"{use} ({address}) - {error.Message} ({error.NativeErrorCode})");
                }
            }
        });
        return failures.Count == 0 ? null :
            new(failed, $"Windows Credential Manager could not save {string.Join(Environment.NewLine, failures)}.");
    }

    internal static void TestFolders(
        Host host, string name, UserCredential saved, ConnectionAttempt attempt, CancellationToken token)
    {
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
            attempt.Stage = "creating the SMB test session (LogonUser)";
            if (!LogonUserW(user, domain, password, newCredentials, winnt50, out var identity))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (identity)
                WindowsIdentity.RunImpersonated(identity, () =>
                {
                    // A temporary session also tests sign-ins that have no drive letters.
                    var resource = new NetworkResource { RemoteName = $@"\\{name}\IPC$" };
                    const int temporary = 4;
                    token.ThrowIfCancellationRequested();
                    attempt.Stage = "connecting to IPC$ (WNetAddConnection2)";
                    long signIn = attempt.ElapsedMs;
                    int status = WNetAddConnection2W(ref resource, password, account.Username, temporary);
                    attempt.SignInMs = attempt.ElapsedMs - signIn;
                    if (status != 0)
                    {
                        attempt.Smb = "Failed";
                        throw new Win32Exception(status);
                    }
                    attempt.Smb = "Passed";
                    try
                    {
                        foreach (var share in host.Shares)
                        {
                            token.ThrowIfCancellationRequested();
                            attempt.Stage = $"testing folder access for drive {share.Drive}:";
                            string path = share.Remote(name);
                            long start = attempt.ElapsedMs;
                            try
                            {
                                CheckFolder(path);
                                attempt.Folders.Enqueue(new(share.Drive, null, attempt.ElapsedMs - start));
                            }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                            {
                                int? code = (ex.HResult >> 16 & 0xffff) == 0x8007 ? ex.HResult & 0xffff : null;
                                attempt.Folders.Enqueue(new(share.Drive, ex.Message, attempt.ElapsedMs - start, code));
                            }
                        }
                    }
                    finally
                    {
                        attempt.Stage = "closing the SMB test session (WNetCancelConnection2)";
                        WNetCancelConnection2W(resource.RemoteName, 0, false);
                    }
                });
        });
    }

    // A connected drive can still be stale. Opening the folder also works for empty shares.
    private static void CheckFolder(string path)
    {
        using var entries = Directory.EnumerateFileSystemEntries(path).GetEnumerator();
        entries.MoveNext();
    }

    public static async Task EnsureMappedAsync(Host host, Selection selected, Share share, UserCredential login,
        ConnectionAttempt attempt, CancellationToken token)
    {
        string drive = share.Drive + ":";
        string root = drive + @"\";
        string remote = share.Remote(host.Name);
        bool Matches(string path) => host.Names.Any(name =>
            path.TrimEnd('\\').Equals(share.Remote(name), StringComparison.OrdinalIgnoreCase));
        var current = new StringBuilder(32768);
        int length = current.Capacity;
        attempt.Stage = $"reading the mapping for {drive} (WNetGetConnection)";
        int result = WNetGetConnectionW(drive, current, ref length);
        const int unavailable = 1201, notConnected = 2250;
        if (result is not (0 or unavailable or notConnected))
            throw new Win32Exception(result);
        token.ThrowIfCancellationRequested();
        // Report conflicts without revealing an unrelated mapping's UNC path.
        string Describe(string path) => path.TrimEnd('\\').Equals(remote, StringComparison.OrdinalIgnoreCase)
            ? "Configured path" : Matches(path) ? "Configured alias" : "Different path";
        attempt.Drive = attempt.Drive! with
        {
            Mapping = result switch { unavailable => "Disconnected", notConnected => "None", _ => Describe(current.ToString()) }
        };

        attempt.Stage = $"reading the saved drive profile for {drive}";
        using var profile = Registry.CurrentUser.OpenSubKey(@"Network\" + share.Drive);
        var remembered = profile?.GetValue("RemotePath") as string;
        attempt.Drive = attempt.Drive with { Profile = remembered == null ? "None" : Describe(remembered) };
        if (remembered != null && !Matches(remembered))
            throw new IOException($"{drive} is reserved for another path. Choose another letter.");
        if (result != notConnected)
        {
            var existing = result == 0 ? current.ToString() : remembered;
            if (existing == null || !Matches(existing))
                throw new IOException($"{drive} already belongs to another connection.");
            if (result == 0)
            {
                try
                {
                    // Keep a healthy legacy alias only when it still reaches the verified destination.
                    var name = host.Names.First(n => existing.TrimEnd('\\').Equals(share.Remote(n), StringComparison.OrdinalIgnoreCase));
                    attempt.Stage = $"verifying the existing destination for {drive}";
                    await Routes.VerifyDestinationAsync(host, selected, token, alias: name);
                    token.ThrowIfCancellationRequested();
                    attempt.Stage = $"opening the mapped folder on {drive}";
                    CheckFolder(root);
                    return;
                }
                catch (Exception ex) when (ex is IOException or Win32Exception or TimeoutException &&
                    !Sync.AuthenticationFailed(ex))
                {
                    // Reconnect this managed drive using the saved sign-in.
                }
            }
        }

        attempt.Stage = $"verifying the destination for {drive}";
        await Routes.VerifyDestinationAsync(host, selected, token);
        WithPassword(login, (password, _) =>
        {
            token.ThrowIfCancellationRequested();
            if (result == 0)
            {
                // Preserve any existing profile and refuse to interrupt open files.
                attempt.Stage = $"disconnecting {drive} (WNetCancelConnection2)";
                int cancel = WNetCancelConnection2W(drive, 0, false);
                if (cancel != 0 && cancel != notConnected)
                    throw new Win32Exception(cancel);
            }
            var resource = new NetworkResource { Type = 1, LocalName = drive, RemoteName = remote };
            token.ThrowIfCancellationRequested();
            const int temporary = 4, updateProfile = 1;
            attempt.Stage = $"connecting {drive} (WNetAddConnection2)";
            int status = WNetAddConnection2W(ref resource, password, login.Username,
                remembered == null ? temporary : updateProfile);
            if (status != 0) throw new Win32Exception(status);
        });

        // Explorer may already show a disconnected drive. Refresh its cached status too.
        const int SHCNE_DRIVEADD = 0x100, SHCNE_UPDATEITEM = 0x2000;
        const uint SHCNF_PATHW = 0x5, SHCNF_FLUSHNOWAIT = 0x3000;
        token.ThrowIfCancellationRequested();
        attempt.Stage = $"refreshing {drive} in Explorer (SHChangeNotify)";
        SHChangeNotify(SHCNE_DRIVEADD, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root, 0);
        if (result != notConnected || remembered != null)
            SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, root, 0);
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

    [DllImport("shell32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern void SHChangeNotify(int eventId, uint flags, string item1, nint item2);
}
