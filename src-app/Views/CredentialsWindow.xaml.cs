using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace WindowsCredSync;

public partial class CredentialsWindow : Window
{
    private sealed record Row(Host Host, Login Login, string Choice)
    {
        public string Title => $"{Host.Name} · {Login.Label}";
    }

    public event Action? Applied;

    public CredentialsWindow()
    {
        InitializeComponent();
        Refresh();
    }

    private void Refresh()
    {
        var settings = SettingsStore.Read();
        var credentials = UserCredentials.Read();
        var rows = (from host in settings.Hosts
                    from login in host.Logins
                    let key = login.Key(host.Name)
                    select new Row(host, login, credentials.Get(key)?.Username ??
                        (credentials.Decided(key) ? "Skipped" : "Not provided"))).ToList();
        Rows.ItemsSource = rows;
        Empty.Visibility = rows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    public void ShowStatus(string status, string details, bool busy, bool failed)
    {
        Status.Text = status;
        Status.Foreground = failed ? Brushes.LightSalmon : Brushes.White;
        Details.Text = details;
        DetailsPanel.Visibility = details.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        Rows.IsEnabled = ApplyButton.IsEnabled = ConfigureButton.IsEnabled = TestButton.IsEnabled = !busy;
    }

    private void About(object sender, RoutedEventArgs e) =>
        new AboutWindow { Owner = this }.ShowDialog();

    private void TestConnections(object sender, RoutedEventArgs e) =>
        new DiagnosticsWindow { Owner = this }.ShowDialog();

    private void Change(object sender, RoutedEventArgs e)
    {
        try
        {
            var row = (Row)((Button)sender).DataContext;
            var dialog = new LoginWindow(row.Host, row.Login, UserCredentials.Read()) { Owner = this };
            if (dialog.ShowDialog() == true) Refresh();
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
            Refresh();
            await LmhostsClient.SendAsync("PRUNE", CancellationToken.None);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223) { }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Title); }
        finally { IsEnabled = true; }
    }

    private void Apply(object sender, RoutedEventArgs e)
    {
        Close();
        Applied?.Invoke();
    }
}
