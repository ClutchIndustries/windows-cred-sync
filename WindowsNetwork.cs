using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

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

    private static void WithPassword(Login? login, Action<nint, int> action)
    {
        if (login is null)
        {
            action(0, 0);
            return;
        }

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

    public static void SaveCredential(string host, Login login)
    {
        WithPassword(login, (password, size) =>
        {
            Credential credential = new()
            {
                Type = login.Service == Service.Generic ? 1 : 2, // Generic or domain password
                TargetName = login.Address(host),
                UserName = login.Username,
                CredentialBlob = password,
                CredentialBlobSize = size,
                Persist = 2 // CRED_PERSIST_LOCAL_MACHINE, scoped to this user
            };
            if (!CredWriteW(ref credential, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        });
    }

    public static void Remap(string host, Share share, Login? login)
    {
        string drive = share.Drive + ":";
        string remote = share.Remote(host);
        var current = new StringBuilder(32768);
        int length = current.Capacity;
        int result = WNetGetConnectionW(drive, current, ref length);
        const int unavailable = 1201, notConnected = 2250;
        if (result is not (0 or unavailable or notConnected))
            throw new Win32Exception(result);

        using var profile = Registry.CurrentUser.OpenSubKey(@"Network\" + share.Drive);
        var remembered = profile?.GetValue("RemotePath") as string;
        if (remembered != null && !Matches(remembered, remote))
            throw new IOException($"{drive} is reserved for {remembered}. Choose another letter.");
        if (result != notConnected)
        {
            var existing = result == 0 ? current.ToString() : remembered;
            if (existing == null || !Matches(existing, remote))
                throw new IOException($"{drive} already belongs to another connection.");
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
            int status = WNetAddConnection2W(ref resource, password, login?.Username,
                remembered == null ? temporary : updateProfile);
            if (status != 0) throw new Win32Exception(status);
        });
    }

    private static bool Matches(string path, string remote) =>
        path.TrimEnd('\\').Equals(remote, StringComparison.OrdinalIgnoreCase);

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
        public string LocalName, RemoteName;
        public nint Comment, Provider;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CredWriteW(ref Credential credential, int flags);

    [DllImport("mpr.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WNetGetConnectionW(string drive, StringBuilder remote, ref int length);

    [DllImport("mpr.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WNetCancelConnection2W(string drive, int flags, bool force);

    [DllImport("mpr.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2W(ref NetworkResource resource, nint password, string? username, int flags);
}
