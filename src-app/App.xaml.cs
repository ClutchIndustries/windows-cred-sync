using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace WindowsCredSync;

public partial class App : Application
{
    private enum State { Idle, Working, Ready, Error }
    private readonly CancellationTokenSource _stop = new();
    private EventWaitHandle? _show;
    private RegisteredWaitHandle? _listener;
    private Forms.NotifyIcon? _tray;
    private Forms.ToolStripItem _reapply = null!;
    private CredentialsWindow? _window;
    private State _state;
    private string _summary = "Waiting for setup";
    private string _details = "";
    private RouteWatch? _routes;
    private CancellationTokenSource? _checks;
    private DateTime _modified;
    private readonly DispatcherTimer _settingsTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly DispatcherTimer _debounce = new() { Interval = TimeSpan.FromMilliseconds(450) };
    private TaskCompletionSource _networkChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Dictionary<string, HostResult> _results = new();

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--restart-service"])
        {
            Shutdown(ServiceRestart.Run());
            return;
        }
        if (e.Args is ["--admin"])
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Administrator access is required to change machine settings.");
                new SettingsWindow(SettingsStore.Read()).ShowDialog();
            }
            catch (Exception ex) { MessageBox.Show(ex.Message, "Machine settings"); }
            Shutdown();
            return;
        }
        if (e.Args is ["--logon"])
        {
            try
            {
                if (!SettingsStore.Read().StartAtLogon)
                {
                    Shutdown();
                    return;
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "Could not load settings for this computer");
                Shutdown(1);
                return;
            }
        }

        using var user = WindowsIdentity.GetCurrent();
        _show = new EventWaitHandle(false, EventResetMode.AutoReset,
            $"ClutchFrontier.WindowsCredSync.{user.User!.Value}",
            new NamedWaitHandleOptions { CurrentUserOnly = true, CurrentSessionOnly = true }, out bool first);
        if (!first)
        {
            _show.Set();
            Shutdown();
            return;
        }
        _listener = ThreadPool.RegisterWaitForSingleObject(_show, (_, _) =>
            Dispatcher.BeginInvoke(OpenSettings), null, Timeout.Infinite, false);

        var menu = new Forms.ContextMenuStrip();
        _reapply = menu.Items.Add("Refresh connections", null, (_, _) => Refresh());
        menu.Items.Add("Open settings", null, (_, _) => OpenSettings());
        menu.Items.Add("About", null, (_, _) => ShowAbout());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Quit", null, (_, _) => Shutdown());
        _tray = new Forms.NotifyIcon { ContextMenuStrip = menu };
        _tray.BalloonTipClicked += (_, _) => OpenSettings();
        _tray.MouseClick += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Left) OpenSettings();
        };
        Update(State.Idle, _summary);
        _tray.Visible = true;
        _routes = new RouteWatch(Changed);
        NetworkChange.NetworkAddressChanged += AddressChanged;
        NetworkChange.NetworkAvailabilityChanged += AvailabilityChanged;
        SystemEvents.PowerModeChanged += PowerChanged;
        _debounce.Tick += (_, _) =>
        {
            _debounce.Stop();
            _networkChanged.TrySetResult();
            _networkChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);
        };
        _modified = SettingsStore.Modified;
        _settingsTimer.Tick += (_, _) =>
        {
            if (SettingsStore.Modified != _modified) Refresh();
        };
        _settingsTimer.Start();
        Updates.Changed += () => _window?.ShowUpdate();
        _ = WatchUpdatesAsync(e.Args is ["--logon"]);
        if (e.Args is ["--setup"])
        {
            Update(State.Idle, "Review your sign-ins and connections");
            OpenSettings();
            Refresh();
        }
        else Apply(initial: e.Args is not ["--logon"]);
    }

    private async Task WatchUpdatesAsync(bool logon)
    {
        try
        {
            if (logon) await Task.Delay(TimeSpan.FromSeconds(30), _stop.Token);
            using var timer = new PeriodicTimer(TimeSpan.FromHours(6));
            do
            {
                await Updates.CheckAsync();
                if (logon && Updates.Available is { } update)
                    _tray?.ShowBalloonTip(5000, "There's a new update",
                        $"Clutch Cred Sync {update.Version} is available. Open settings to review it.", Forms.ToolTipIcon.Info);
                logon = false;
            } while (await timer.WaitForNextTickAsync(_stop.Token));
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
    }

    internal void ShowAbout()
    {
        if (Windows.OfType<AboutWindow>().FirstOrDefault() is { } open)
        {
            open.Activate();
            return;
        }
        var about = new AboutWindow { Owner = _window };
        if (_window == null) about.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        about.ShowDialog();
    }

    private void OpenSettings()
    {
        if (_window is null)
        {
            try { _window = new CredentialsWindow(); }
            catch (Exception ex)
            {
                MessageBox.Show($"Cannot read settings.\n\n{ex.Message}\n\nSaved settings were left unchanged.",
                    "Clutch Cred Sync", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            _window.Closed += (_, _) => _window = null;
            _window.Applied += () => Apply();
            _window.RefreshRequested += Refresh;
            _window.RestartRequested += RestartService;
            _window.ShowUpdate();
            _ = Updates.CheckAsync();
            UpdateWindow();
            _window.Show();
        }
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    private void AddressChanged(object? sender, EventArgs e) => Changed();
    private void AvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e) => Changed();
    private void PowerChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Resume) Changed();
    }

    private void Changed() => Dispatcher.BeginInvoke(() =>
    {
        if (_stop.IsCancellationRequested) return;
        if (!_debounce.IsEnabled) _debounce.Start();
    });

    private async void Apply(bool initial = false)
    {
        if (_state == State.Working) return;
        _checks?.Cancel();
        _results.Clear();
        try
        {
            var settings = SettingsStore.Read();
            Update(State.Working, "Checking your sign-ins…");
            var credentials = UserCredentials.Read();
            foreach (var host in settings.Hosts)
                if (host.Credential.Configured && !credentials.Decided(host.CredentialKey))
                    new LoginWindow(host, credentials) { Owner = _window }.ShowDialog();

            Update(State.Working, "Updating your saved sign-ins…");
            await Task.WhenAll(settings.Hosts.Select(host =>
                Sync.For(host).RefreshAsync(host, credentials, _stop.Token)));
            Update(State.Idle, "Sign-ins updated");
            Refresh();
            if (initial && settings.Hosts.Count == 0) OpenSettings();
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (Exception ex) { Update(State.Error, "Could not apply settings", ex.Message); }
    }

    private async void RestartService()
    {
        if (_state == State.Working || _stop.IsCancellationRequested) return;
        _checks?.Cancel();
        Update(State.Working, "Restarting service…");
        try { await ServiceRestart.RequestAsync(); }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Could not restart the Clutch Cred Sync service"); }
        finally
        {
            if (!_stop.IsCancellationRequested)
            {
                Update(State.Idle, "Checking connections…");
                Refresh();
            }
        }
    }

    private async void Refresh()
    {
        _debounce.Stop();
        if (_state == State.Working || _stop.IsCancellationRequested) return;
        _checks?.Cancel();
        _checks?.Dispose();
        _checks = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        var token = _checks.Token;
        try
        {
            _modified = SettingsStore.Modified;
            var settings = SettingsStore.Read();
            _results.Clear();
            _window?.LoadSettings(settings);
            Update(State.Idle, "Checking connections…");
            if (settings.Hosts.Count == 0)
            {
                var attempt = new ConnectionAttempt { Stage = "removing unused LMHOSTS entries" };
                await attempt.RunAsync(t => LmhostsClient.SendAsync("PRUNE", t), token);
                if (!token.IsCancellationRequested) Update(State.Idle, "Ask your administrator to set up connections for this computer.");
                return;
            }
            foreach (var host in settings.Hosts) _ = MonitorAsync(host, settings.Hosts.Count, token);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex) { if (!token.IsCancellationRequested) Update(State.Error, "Could not check connections", ex.Message, true); }
    }

    private async Task MonitorAsync(Host host, int count, CancellationToken token)
    {
        int retry = 3;
        var progress = new Progress<CheckResult>(check =>
        {
            if (token.IsCancellationRequested || _results.ContainsKey(host.Name)) return;
            _results[host.Name] = new(check, false, [], CheckingDrives: true);
            if (count == 1) Update(State.Idle, $"{host.Name} found. Checking network drives…");
            else UpdateWindow();
        });
        try
        {
            while (true)
            {
                // A network notification wakes the next poll without resetting this attempt's deadline.
                var changed = _networkChanged.Task;
                HostResult result;
                try
                {
                    result = await Sync.For(host).CheckAsync(host, progress, token);
                }
                catch (Exception ex) when (!token.IsCancellationRequested)
                {
                    result = new(new(null, [ex.Message], DateTimeOffset.Now, "Connection check failed"), false, []);
                }
                token.ThrowIfCancellationRequested();
                _results[host.Name] = result;
                bool failed = _results.Values.Any(r => !r.Success && !r.CheckingDrives);
                int ready = _results.Values.Count(r => r.Success);
                string summary = $"{ready} of {count} hosts ready";
                if (count == 1) summary = failed ? "Connection needs attention" : "Connection ready";
                Update(failed ? State.Error : ready == count ? State.Ready : State.Idle, summary, quiet: true);
                if (result.Available) retry = 3;
                await Task.WhenAny(changed, Task.Delay(TimeSpan.FromSeconds(result.Available ? 15 : retry), token));
                token.ThrowIfCancellationRequested();
                if (!result.Available) retry = Math.Min(60, retry * 2);
            }
        }
        catch (Exception) when (token.IsCancellationRequested) { }
    }

    private void Update(State state, string summary, string details = "", bool quiet = false)
    {
        if (_tray == null) return;
        if (_tray.Icon == null || state != _state)
        {
            var previous = _tray.Icon;
            _tray.Icon = DrawIcon(state);
            previous?.Dispose();
        }
        (_state, _summary, _details) = (state, summary, details);
        _reapply.Enabled = state != State.Working;
        string label = "Clutch Cred Sync\n" + summary;
        _tray.Text = label.Length > 125 ? label[..124] + "…" : label;
        UpdateWindow();
        if (!quiet && state == State.Error)
            _tray.ShowBalloonTip(5000, "Clutch Cred Sync", summary, Forms.ToolTipIcon.Warning);
    }

    private void UpdateWindow() => _window?.ShowStatus(_summary, _details, _results, _state == State.Working, _state == State.Error);

    private static Icon DrawIcon(State state)
    {
        using var image = new Bitmap(32, 32);
        using var graphics = Graphics.FromImage(image);
        using var appIcon = Icon.ExtractAssociatedIcon(Environment.ProcessPath!);
        if (appIcon != null) graphics.DrawIcon(appIcon, new Rectangle(0, 0, 32, 32));
        graphics.SmoothingMode = SmoothingMode.AntiAlias;
        graphics.FillEllipse(Brushes.MidnightBlue, 15, 15, 18, 18);
        graphics.FillEllipse(state switch
        {
            State.Working => Brushes.Gold, State.Ready => Brushes.SpringGreen,
            State.Error => Brushes.Tomato, _ => Brushes.LightGray
        }, 17, 17, 14, 14);
        nint handle = image.GetHicon();
        try
        {
            using var icon = Icon.FromHandle(handle);
            return (Icon)icon.Clone();
        }
        finally { DestroyIcon(handle); }
    }

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(nint handle);

    protected override void OnExit(ExitEventArgs e)
    {
        _stop.Cancel();
        _debounce.Stop();
        _settingsTimer.Stop();
        _routes?.Dispose();
        NetworkChange.NetworkAddressChanged -= AddressChanged;
        NetworkChange.NetworkAvailabilityChanged -= AvailabilityChanged;
        SystemEvents.PowerModeChanged -= PowerChanged;
        _listener?.Unregister(null);
        _show?.Dispose();
        if (_tray != null)
        {
            _tray.Visible = false;
            _tray.ContextMenuStrip?.Dispose();
            _tray.Icon?.Dispose();
            _tray.Dispose();
            _tray = null;
        }
        base.OnExit(e);
    }
}
