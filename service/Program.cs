using System.IO.Pipes;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace WindowsCredSync;

internal static class Program
{
    private static readonly CancellationTokenSource Stop = new();
    private static readonly ServiceMain Entry = Run;
    private static readonly ControlHandler Handler = Control;
    private static nint _handle;

    private static int Main()
    {
        ServiceEntry[] table = [new() { Name = Lmhosts.ServiceName, Main = Entry }, default];
        return StartServiceCtrlDispatcherW(table) ? 0 : Marshal.GetLastWin32Error();
    }

    private static void Run(int argc, nint argv)
    {
        _handle = RegisterServiceCtrlHandlerW(Lmhosts.ServiceName, Handler);
        if (_handle == 0) return;
        Report(2); // SERVICE_START_PENDING
        try
        {
            using var pipe = OpenPipe();
            Report(4); // SERVICE_RUNNING
            ServeAsync(pipe, Stop.Token).GetAwaiter().GetResult();
            LmhostsFile.ApplyAsync([]).GetAwaiter().GetResult();
            Report(1);
        }
        catch { Report(1, 1064); } // ERROR_EXCEPTION_IN_SERVICE
    }

    private static NamedPipeServerStream OpenPipe()
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var acl = new PipeSecurity();
        acl.SetOwner(system);
        acl.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        acl.AddAccessRule(new PipeAccessRule(interactive, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Lmhosts.PipeName, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 512, 512, acl);
    }

    private static async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            bool connected = false;
            try
            {
                await pipe.WaitForConnectionAsync(stop);
                connected = true;
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
                timeout.CancelAfter(TimeSpan.FromSeconds(3));
                var command = await Lmhosts.ReceiveAsync(pipe, timeout.Token);
                timeout.CancelAfter(Timeout.Infinite);
                string result;
                try { result = await RefreshAsync(command, stop); }
                catch (InvalidDataException ex) { result = ex.Message; }
                catch (Exception) { result = "Could not update LMHOSTS or reload the NetBIOS cache."; }
                timeout.CancelAfter(TimeSpan.FromSeconds(3));
                await Lmhosts.SendAsync(pipe, result, timeout.Token);
                // Let the client read the reply before disconnecting the pipe.
                await pipe.ReadExactlyAsync(new byte[1], timeout.Token);
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            finally
            {
                if (connected) pipe.Disconnect();
            }
        }
    }

    // Clients request a refresh. Only machine policy supplies names and addresses to the writer.
    private static async Task<string> RefreshAsync(string command, CancellationToken token)
    {
        var endpoints = SettingsStore.Read().Hosts.SelectMany(h => h.Endpoints)
            .Where(e => e.CheckNetBios && e.Addresses.Count > 0).ToArray();
        if (command == "PRUNE")
        {
            await LmhostsFile.ApplyAsync(endpoints);
            return "OK";
        }
        var endpoint = endpoints.SingleOrDefault(e => command == $"CHECK {e.Name}")
            ?? throw new InvalidDataException("Unknown connection. Refresh machine settings.");
        string? pin = await Lmhosts.FirstRespondingAsync(endpoint.Addresses, async ip =>
        {
            using var ping = new Ping();
            try
            {
                var reply = await ping.SendPingAsync(IPAddress.Parse(ip), TimeSpan.FromSeconds(2), cancellationToken: token);
                return reply.Status == IPStatus.Success;
            }
            catch (PingException) { return false; }
        });
        await LmhostsFile.ApplyAsync(endpoints, endpoint.Name, pin);
        return pin ?? "OK";
    }

    private static void Control(int code)
    {
        if (code != 1) return; // SERVICE_CONTROL_STOP
        Report(3);
        Stop.Cancel();
    }

    private static void Report(int state, int error = 0)
    {
        var status = new ServiceStatus
        {
            Type = 0x10, State = state, Accepted = state == 4 ? 1 : 0,
            Error = error, WaitHint = state is 2 or 3 ? 40000 : 0
        };
        SetServiceStatus(_handle, ref status);
    }

    private delegate void ServiceMain(int argc, nint argv);
    private delegate void ControlHandler(int code);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceEntry { public string Name; public ServiceMain Main; }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public int Type, State, Accepted, Error, SpecificError, Checkpoint, WaitHint;
    }

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceEntry[] table);

    [DllImport("advapi32.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern nint RegisterServiceCtrlHandlerW(string name, ControlHandler handler);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    private static extern bool SetServiceStatus(nint handle, ref ServiceStatus status);
}
