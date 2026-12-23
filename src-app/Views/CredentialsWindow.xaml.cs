using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace WindowsCredSync;

public partial class CredentialsWindow : Window
{
    private sealed record Row(Host Host, Login Login, string Choice)
    {
        public string Title => $"{Host.Name} · {Login.Name}";
    }

    public event Action? Applied;
    public event Action? RefreshRequested;
    public event Action? RestartRequested;
    private readonly ObservableCollection<ConnectionStatus> _connections = [];
    private bool _busy;

    public CredentialsWindow()
    {
        InitializeComponent();
        Connections.ItemsSource = _connections;
        LoadSettings(SettingsStore.Read());
        Closed += (_, _) => _run?.Cancel();
    }

    internal void ShowUpdate()
    {
        var update = Updates.Available;
        UpdateMessage.Text = update == null ? "" : $"Update available · {update.Version}  ";
        UpdateBar.Visibility = update == null ? Visibility.Collapsed : Visibility.Visible;
    }

    internal void LoadSettings(Settings settings)
    {
        _connections.Clear();
        foreach (var host in settings.Hosts) _connections.Add(new(host, null));
        LoadCredentials();
    }

    private void LoadCredentials()
    {
        var credentials = UserCredentials.Read();
        for (int i = 0; i < _connections.Count; i++)
        {
            var connection = _connections[i];
            bool available = connection.Host.SmbLogin is { } smb && credentials.Get(smb.Key(connection.Name)) != null;
            if (connection.HasSmbCredential != available) _connections[i] = connection with { HasSmbCredential = available };
        }
        var rows = (from connection in _connections
                    let host = connection.Host
                    from login in host.Logins
                    let key = login.Key(host.Name)
                    select new Row(host, login, credentials.Get(key)?.Username ??
                        (credentials.Decided(key) ? "Skipped" : "Not provided"))).ToList();
        Rows.ItemsSource = rows;
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    internal void ShowStatus(string status, string details, IReadOnlyDictionary<string, HostResult> results,
        bool busy, bool failed)
    {
        Status.Text = status;
        Status.Foreground = failed ? Brushes.Firebrick : (Brush)FindResource("Ink");
        Details.Text = details;
        Details.Visibility = details.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        for (int i = 0; i < _connections.Count; i++)
        {
            var current = _connections[i];
            var result = results.GetValueOrDefault(current.Name);
            if (current.Result != result) _connections[i] = current with { Result = result };
        }
        _busy = busy;
        UpdateActions();
    }

    private void UpdateActions()
    {
        Rows.IsEnabled = ApplyButton.IsEnabled = ConfigureButton.IsEnabled =
            RefreshButton.IsEnabled = RestartButton.IsEnabled = !_busy && _run == null;
        RunButton.IsEnabled = !_busy || _run != null;
        CopyButton.IsEnabled = _run == null && Report.Text.Length > 0;
    }

    private void About(object sender, RoutedEventArgs e) =>
        ((App)Application.Current).ShowAbout();

    private void RefreshConnections(object sender, RoutedEventArgs e) => RefreshRequested?.Invoke();

    private void RestartService(object sender, RoutedEventArgs e) => RestartRequested?.Invoke();

    private void CloseWindow(object sender, RoutedEventArgs e) => Close();

    private void Change(object sender, RoutedEventArgs e)
    {
        try
        {
            var row = (Row)((Button)sender).DataContext;
            var dialog = new LoginWindow(row.Host, row.Login, UserCredentials.Read()) { Owner = this };
            if (dialog.ShowDialog() == true) LoadCredentials();
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Title); }
    }

    private async void Configure(object sender, RoutedEventArgs e)
    {
        try
        {
            IsEnabled = false;
            using var editor = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "--admin")
                { UseShellExecute = true, Verb = "runas" });
            if (editor == null) return;
            await editor.WaitForExitAsync();
            Tabs.SelectedItem = StatusTab;
            RefreshRequested?.Invoke();
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Title); }
        finally { IsEnabled = true; }
    }

    private void Apply(object sender, RoutedEventArgs e)
    {
        Tabs.SelectedItem = StatusTab;
        Applied?.Invoke();
    }
}
