using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WindowsCredSync;

internal static class ServiceRestart
{
    internal static async Task RequestAsync()
    {
        using var helper = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "--restart-service")
        {
            UseShellExecute = true,
            Verb = "runas"
        }) ?? throw new InvalidOperationException("Windows could not start the service restart process.");
        await helper.WaitForExitAsync();
        if (helper.ExitCode != 0) throw new Win32Exception(helper.ExitCode);
    }

    // The elevated process accepts no service name or commands from the caller.
    internal static int Run()
    {
        const int connect = 0x01, query = 0x04, start = 0x10, stop = 0x20, controlStop = 1;
        using var manager = OpenSCManagerW(0, 0, connect);
        if (manager.IsInvalid) return Marshal.GetLastPInvokeError();
        using var service = OpenServiceW(manager, Lmhosts.ServiceName, query | start | stop);
        if (service.IsInvalid) return Marshal.GetLastPInvokeError();

        try
        {
            var status = ReadStatus(service);
            if (status.State == State.StartPending) WaitFor(service, State.Running);
            if (status.State is not (State.Stopped or State.StopPending) &&
                !ControlService(service, controlStop, out _))
                return Marshal.GetLastPInvokeError();
            WaitFor(service, State.Stopped);
            if (!StartServiceW(service, 0, 0)) return Marshal.GetLastPInvokeError();
            WaitFor(service, State.Running);
            return 0;
        }
        catch (Win32Exception ex) { return ex.NativeErrorCode; }
    }

    private static void WaitFor(ServiceHandle service, State target)
    {
        var elapsed = Stopwatch.StartNew();
        while (true)
        {
            var status = ReadStatus(service);
            if (status.State == target) return;
            if (status.State == State.Stopped)
                throw new Win32Exception(status.ExitCode != 0 ? status.ExitCode : 1067);
            if (elapsed.Elapsed >= TimeSpan.FromSeconds(45)) throw new Win32Exception(1460);
            Thread.Sleep(250);
        }
    }

    private static ServiceStatus ReadStatus(ServiceHandle service)
    {
        if (!QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatusProcess>(), out _))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        return status.Status;
    }

    private enum State { Stopped = 1, StartPending, StopPending, Running }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int Type;
        public State State;
        public int Accepted, ExitCode, SpecificError, Checkpoint, WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public ServiceStatus Status;
        public int ProcessId, Flags;
    }

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern ServiceHandle OpenSCManagerW(nint machine, nint database, int access);
    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenServiceW(ServiceHandle manager, string name, int access);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ControlService(ServiceHandle service, int control, out ServiceStatus status);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool StartServiceW(ServiceHandle service, int count, nint arguments);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatusEx(ServiceHandle service, int level, out ServiceStatusProcess status,
        int size, out int needed);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(nint handle);
}
