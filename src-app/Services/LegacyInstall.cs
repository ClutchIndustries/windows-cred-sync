using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace WindowsCredSync;

internal static class LegacyInstall
{
    // Windows Installer cannot upgrade across user and machine installation contexts.
    private const string UserUpgradeCode = "{C7B6BC0B-8912-4191-B80D-9F857869082B}";

    public static void RemoveForCurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return;
        List<string> products = [];
        for (uint index = 0; ; index++)
        {
            var code = new StringBuilder(39);
            uint result = MsiEnumRelatedProductsW(UserUpgradeCode, 0, index, code);
            if (result == 259) break; // ERROR_NO_MORE_ITEMS
            if (result != 0) throw new Win32Exception((int)result);
            var state = new StringBuilder(8);
            uint length = (uint)state.Capacity;
            const uint userUnmanaged = 2;
            if (MsiGetProductInfoExW(code.ToString(), null, userUnmanaged, "State", state, ref length) == 0 &&
                state.ToString() == "5")
                products.Add(code.ToString());
        }

        foreach (var product in products)
        {
            var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
            {
                UseShellExecute = false, ArgumentList = { "/x", product, "/qn", "/norestart" }
            };
            // The machine install can still be releasing the Windows Installer mutex.
            for (int attempt = 0; ; attempt++)
            {
                using var process = Process.Start(info) ?? throw new IOException("Could not start Windows Installer.");
                process.WaitForExit();
                if (process.ExitCode is 0 or 1605 or 3010) break;
                if (process.ExitCode != 1618 || attempt >= 10)
                    throw new IOException($"Windows could not remove the previous per-user installation (MSI {process.ExitCode}).");
                Thread.Sleep(1000);
            }
        }
    }

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiEnumRelatedProductsW(string upgradeCode, uint reserved, uint index, StringBuilder product);

    [DllImport("msi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiGetProductInfoExW(string product, string? sid, uint context, string property,
        StringBuilder value, ref uint length);
}
