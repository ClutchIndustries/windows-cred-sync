using System.IO.Pipes;
using System.Collections.Concurrent;
using System.Text.Json;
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
        int error = 0;
        try
        {
            using var routes = new RouteWatch(() => Interlocked.Increment(ref _network));
            var workers = Enumerable.Range(0, 12).Select(i => ServeAsync(OpenPipe(i == 0), Stop.Token)).ToArray();
            Report(4); // SERVICE_RUNNING
            Task.WhenAll(workers).GetAwaiter().GetResult();
            LmhostsFile.ApplyAsync(clear: true).GetAwaiter().GetResult();
        }
        catch { error = 1064; } // ERROR_EXCEPTION_IN_SERVICE
        // Report SERVICE_STOPPED once, after the workers, pipes and route watcher are disposed.
        Report(1, error);
    }

    private static NamedPipeServerStream OpenPipe(bool first)
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var acl = new PipeSecurity();
        acl.SetOwner(system);
        acl.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
        var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        acl.AddAccessRule(new PipeAccessRule(interactive, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return NamedPipeServerStreamAcl.Create(Lmhosts.PipeName, PipeDirection.InOut, 12,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : 0), 512, 512, acl);
    }

    private static async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stop)
    {
        using (pipe)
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
                timeout.CancelAfter(TimeSpan.FromMinutes(2));
                // A superseded tray check closes its pipe. Cancel pending probes before committing.
                using var request = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
                var ack = WaitForReplyAsync(pipe, request, timeout.Token);
                string result;
                try
                {
                    try { result = await RefreshAsync(command, request.Token); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { result = "ERROR " + ex.Message; }
                    timeout.CancelAfter(TimeSpan.FromSeconds(3));
                    await Lmhosts.SendAsync(pipe, result, request.Token);
                }
                finally
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(3));
                    await ack;
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            finally
            {
                if (connected) pipe.Disconnect();
            }
        }
    }

    private static async Task WaitForReplyAsync(Stream pipe, CancellationTokenSource request, CancellationToken token)
    {
        try { await pipe.ReadExactlyAsync(new byte[1], token); }
        finally { request.Cancel(); }
    }

    private sealed class HostState
    {
        internal readonly SemaphoreSlim Gate = new(1);
        internal CheckResult? Last;
        internal string? Revision;
    }

    private static readonly ConcurrentDictionary<string, HostState> States = new(StringComparer.OrdinalIgnoreCase);
    private static long _network;

    // Clients request a refresh. Only machine policy supplies names and addresses to the writer.
    private static async Task<string> RefreshAsync(string command, CancellationToken token)
    {
        if (command == "PRUNE")
        {
            await LmhostsFile.ApplyAsync(token: token);
            return "OK";
        }
        if (command.Split(' ') is not [var action, var name, var revision] || action is not ("CHECK" or "TEST"))
            throw new InvalidDataException("Invalid connection request.");
        var modified = SettingsStore.Modified;
        var host = SettingsStore.Read().Hosts.SingleOrDefault(h => h.Name == name && h.Revision == revision)
            ?? throw new InvalidDataException("Unknown connection. Refresh machine settings.");
        var state = States.GetOrAdd(name, _ => new());
        await state.Gate.WaitAsync(token);
        try
        {
            bool test = action == "TEST";
            if (!test && revision != state.Revision)
            {
                await LmhostsFile.ApplyAsync(token: token);
                state.Revision = revision;
            }
            long network = Interlocked.Read(ref _network);
            void CheckCurrent()
            {
                token.ThrowIfCancellationRequested();
                if (network != Interlocked.Read(ref _network) || SettingsStore.Modified != modified)
                    throw new OperationCanceledException("Route or machine settings changed.");
            }
            async Task<Destination> Probe(ConnectionMethod method, CancellationToken cancellation)
            {
                CheckCurrent();
                string? preferred = method.Kind != MethodKind.NetBios && !host.PreferPriority &&
                    state.Last?.Selected?.Method == method
                    ? state.Last.Selected.Destination.Ip : null;
                var destination = await Probes.CheckAsync(host, method, !test, preferred, cancellation);
                CheckCurrent();
                if (!test)
                {
                    var choice = new Selection(method, destination);
                    await LmhostsFile.ApplyAsync(host, choice, cancellation);
                    // A fixed pin stays in place even when Windows has no route to it.
                    if (!choice.IsFixedPin(host))
                        await Routes.VerifyDestinationAsync(host, choice, cancellation, host.UseLmhosts);
                    CheckCurrent();
                }
                return destination;
            }

            var previous = state.Last;
            var check = await Selector.ChooseAsync(host, previous?.Selected, Probe, test, token);
            CheckCurrent();
            if (test)
            {
                check = check with { LastLive = previous, ManagedEntry = LmhostsFile.DescribeEntry(host.Name) };
                // Test the current DHCP address even if the live pin has not refreshed yet.
                if (check.Selected != previous?.Selected && check.Selected?.Method.Kind != MethodKind.NetBios)
                    check = check with { Selected = null, Reason = "Selection differs from live state. Wait for refresh." };
            }
            else
            {
                if (check.Selected == null) await LmhostsFile.ApplyAsync(host, null, token);
                CheckCurrent();
                if (previous != null && previous.Selected == check.Selected)
                    check = check with { Reason = previous.Reason };
                state.Last = check;
            }
            return JsonSerializer.Serialize(check);
        }
        finally { state.Gate.Release(); }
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
