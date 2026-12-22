using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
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

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--admin"])
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Administrator access is required to change machine settings.");
                var settings = SettingsStore.Read();
                if (settings.Hosts.Count == 0 && System.IO.File.Exists(UserCredentials.LegacyFile) &&
                    MessageBox.Show("Import this account's previous host names, IP addresses, credential requirements and drives for review? Passwords stay private.",
                        "Windows Cred Sync", MessageBoxButton.YesNo) == MessageBoxResult.Yes)
                    settings = UserCredentials.ImportLayout();
                new SettingsWindow(settings).ShowDialog();
            }
            catch (Exception ex) { MessageBox.Show(ex.Message, "Machine settings"); }
            Shutdown();
            return;
        }
        if (e.Args is ["--migrate"] or ["--logon"])
        {
            try { LegacyInstall.RemoveForCurrentUser(); }
            catch (Exception ex)
            {
                if (e.Args is ["--migrate"])
                {
                    Shutdown(1);
                    return;
                }
                MessageBox.Show(ex.Message, "Windows Cred Sync", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            if (e.Args is ["--migrate"])
            {
                Shutdown();
                return;
            }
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

        _show = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\ClutchFrontier.WindowsCredSync", out bool first);
        if (!first)
        {
            _show.Set();
            Shutdown();
            return;
        }
        _listener = ThreadPool.RegisterWaitForSingleObject(_show, (_, _) =>
            Dispatcher.BeginInvoke(OpenSettings), null, Timeout.Infinite, false);

        var menu = new Forms.ContextMenuStrip();
        _reapply = menu.Items.Add("Refresh connections", null, (_, _) => Apply());
        menu.Items.Add("Open settings", null, (_, _) => OpenSettings());
        menu.Items.Add("About", null, (_, _) => new AboutWindow { WindowStartupLocation = WindowStartupLocation.CenterScreen }.ShowDialog());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Quit", null, (_, _) => Shutdown());
        _tray = new Forms.NotifyIcon { ContextMenuStrip = menu };
        _tray.MouseClick += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Left) OpenSettings();
        };
        Update(State.Idle, _summary);
        _tray.Visible = true;
        if (e.Args is ["--setup"])
        {
            Update(State.Idle, "Review your sign-ins and connections");
            OpenSettings();
        }
        else Apply(initial: e.Args is not ["--logon"]);
    }

    private void OpenSettings()
    {
        if (_window is null)
        {
            try { _window = new CredentialsWindow(); }
            catch (Exception ex)
            {
                MessageBox.Show($"Cannot read settings.\n\n{ex.Message}\n\nSaved settings were left unchanged.",
                    "Windows Cred Sync", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            _window.Closed += (_, _) => _window = null;
            _window.Applied += () => Apply();
            UpdateWindow();
            _window.Show();
        }
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    private async void Apply(bool initial = false)
    {
        if (_state == State.Working) return;
        try
        {
            var settings = SettingsStore.Read();
            Update(State.Working, "Checking your sign-ins…");
            var credentials = UserCredentials.Read();
            foreach (var host in settings.Hosts)
                foreach (var login in host.Logins)
                    if (!credentials.Decided(login.Key(host.Name)))
                        new LoginWindow(host, login, credentials).ShowDialog();

            if (settings.Hosts.Count == 0)
            {
                await LmhostsClient.SendAsync("PRUNE", _stop.Token);
                Update(State.Idle, "Ask your administrator to set up connections for this computer.");
                if (initial) OpenSettings();
                return;
            }

            Update(State.Working, "Updating your saved sign-ins…");
            var progress = new Progress<string>(message =>
            {
                if (_state == State.Working) Update(State.Working, message);
            });
            var result = await Sync.ApplyAsync(settings, credentials, progress, _stop.Token);
            if (result.DrivesChanged)
            {
                Update(State.Working, "Restarting File Explorer to show your drives…");
                try { await new ExplorerRestartWindow().RestartAsync(_stop.Token); }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Update(State.Error, "File Explorer couldn't restart. Sign out and back in to see your drives.",
                        $"{result.Details}\n{ex.Message}");
                    return;
                }
            }
            Update(result.Success ? State.Ready : State.Error, result.Summary, result.Details);
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested) { }
        catch (Exception ex) { Update(State.Error, "Could not apply settings", ex.Message); }
    }

    private void Update(State state, string summary, string details = "")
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
        string label = "Windows Cred Sync\n" + summary;
        _tray.Text = label.Length > 125 ? label[..124] + "…" : label;
        UpdateWindow();
        if (state == State.Error)
            _tray.ShowBalloonTip(5000, "Windows Cred Sync", summary, Forms.ToolTipIcon.Warning);
    }

    private void UpdateWindow() => _window?.ShowStatus(_summary, _details, _state == State.Working, _state == State.Error);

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
