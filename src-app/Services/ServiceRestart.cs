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
            return Restart(() => ReadStatus(service),
                () => ControlService(service, controlStop, out _) ? 0 : Marshal.GetLastPInvokeError(),
                () => StartServiceW(service, 0, 0) ? 0 : Marshal.GetLastPInvokeError(),
                () => Thread.Sleep(250));
        }
        catch (Win32Exception ex) { return ex.NativeErrorCode; }
    }

    internal static int Restart(Func<ServiceStatus> read, Func<int> stop, Func<int> start, Action wait)
    {
        const int acceptsStop = 1, alreadyRunning = 1056, cannotAcceptControl = 1061, notActive = 1062;
        const int terminated = 1067, timeout = 1460;
        var limit = TimeSpan.FromSeconds(45);
        var elapsed = Stopwatch.StartNew();
        var status = read();
        bool stopSent = false;
        while (status.State != State.Stopped)
        {
            if (elapsed.Elapsed >= limit) return timeout;
            // The service can change state between the query and the control request.
            if (!stopSent && status.State == State.Running && (status.Accepted & acceptsStop) != 0)
            {
                int error = stop();
                if (error is not (0 or cannotAcceptControl or notActive)) return error;
                stopSent = error == 0;
            }
            wait();
            status = read();
        }

        elapsed.Restart();
        bool startSent = false;
        while (status.State != State.Running)
        {
            if (elapsed.Elapsed >= limit) return timeout;
            if (status.State == State.Stopped)
            {
                if (startSent) return status.ExitCode != 0 ? status.ExitCode : terminated;
                int error = start();
                if (error is not (0 or cannotAcceptControl or alreadyRunning)) return error;
                startSent = error == 0;
            }
            wait();
            status = read();
        }
        return 0;
    }

    private static ServiceStatus ReadStatus(ServiceHandle service)
    {
        if (!QueryServiceStatusEx(service, 0, out var status, Marshal.SizeOf<ServiceStatusProcess>(), out _))
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        return status.Status;
    }

    internal enum State { Stopped = 1, StartPending, StopPending, Running }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ServiceStatus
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
