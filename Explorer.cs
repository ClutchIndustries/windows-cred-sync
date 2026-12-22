using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace WindowsCredSync;

internal static class Explorer
{
    // Register only the shell on our desktop. Restart Manager gives it a chance
    // to close cleanly and identifies it by creation time as well as PID.
    public static async Task RestartAsync()
    {
        int pid = ShellPid();
        if (pid == 0) throw new IOException("No desktop shell was found.");
        using var shell = Process.GetProcessById(pid);
        using var self = Process.GetCurrentProcess();
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
        if (shell.SessionId != self.SessionId || !path.Equals(shell.MainModule?.FileName, StringComparison.OrdinalIgnoreCase))
            throw new IOException("The current desktop shell is not Windows Explorer.");

        var started = shell.StartTime.ToFileTimeUtc();
        var app = new UniqueProcess { Id = pid, Low = (uint)started, High = (uint)(started >> 32) };
        Check(RmStartSession(out int session, 0, new StringBuilder(33)));
        try
        {
            Check(RmRegisterResources(session, 0, 0, 1, ref app, 0, 0));
            int shutdown = RmShutdown(session, 0, 0);
            int restart = RmRestart(session, 0, 0);
            if (ShellPid() == pid && !shell.HasExited)
            {
                Check(shutdown);
                Check(restart);
            }

            for (int i = 0; i < 40; i++)
            {
                int current = ShellPid();
                if (current != 0 && current != pid) return;
                if (i == 19 && current == 0 && shell.HasExited)
                    Process.Start(new ProcessStartInfo(path) { UseShellExecute = false })?.Dispose();
                await Task.Delay(250);
            }
            Check(shutdown);
            Check(restart);
            throw new IOException("Could not verify Explorer restarted.");
        }
        finally { RmEndSession(session); }
    }

    private static int ShellPid()
    {
        GetWindowThreadProcessId(GetShellWindow(), out int pid);
        return pid;
    }

    private static void Check(int result)
    {
        if (result != 0) throw new Win32Exception(result);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UniqueProcess
    {
        public int Id;
        public uint Low, High;
    }

    [DllImport("user32.dll")]
    private static extern nint GetShellWindow();

    [DllImport("user32.dll")]
    private static extern int GetWindowThreadProcessId(nint window, out int pid);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RmStartSession(out int session, int flags, StringBuilder key);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmRegisterResources(int session, int fileCount, nint files,
        int appCount, ref UniqueProcess app, int serviceCount, nint services);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmShutdown(int session, int flags, nint callback);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmRestart(int session, int flags, nint callback);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(int session);
}
