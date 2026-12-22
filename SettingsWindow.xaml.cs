using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Navigation;

namespace WindowsCredSync;

public partial class SettingsWindow : Window
{
    private readonly Settings _settings;
    public static string[] Letters { get; } = Enumerable.Range('A', 26).Select(i => ((char)i).ToString()).ToArray();
    private Host Current => (Host)Hosts.SelectedItem;
    public event Action? Applied;

    public SettingsWindow(Settings settings)
    {
        InitializeComponent();
        BuildVersion.Text = $"v{typeof(SettingsWindow).Assembly.GetName().Version!.ToString(3)}";
        _settings = settings;
        DataContext = settings;
        if (settings.Hosts.Count == 0) settings.Hosts.Add(new());
        Hosts.SelectedIndex = 0;
    }

    private void OpenRepository(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        try { Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true }); }
        catch (Win32Exception)
        {
            MessageBox.Show(this, $"Could not open the browser. Visit {e.Uri}", Title,
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    public void ShowStatus(string status, string details, bool busy, bool failed)
    {
        Status.Text = status;
        Status.Foreground = failed ? Brushes.LightSalmon : Brushes.White;
        Details.Text = details;
        Details.Visibility = details.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        Busy.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        SaveButton.IsEnabled = !busy;
    }

    private void HostChanged(object sender, SelectionChangedEventArgs e)
    {
        Editor.Visibility = Hosts.SelectedItem == null ? Visibility.Collapsed : Visibility.Visible;
        Editor.ScrollToTop();
    }

    private void AddHost(object sender, RoutedEventArgs e)
    {
        var host = new Host();
        _settings.Hosts.Add(host);
        Hosts.SelectedItem = host;
        Hosts.ScrollIntoView(host);
        HostName.Focus();
    }

    private void RemoveHost(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Remove this host from sync? Existing Windows credentials and drives will remain in place.",
            "Remove host", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        _settings.Hosts.Remove(Current);
        if (_settings.Hosts.Count > 0) Hosts.SelectedIndex = 0;
    }

    private void AddLogin(object sender, RoutedEventArgs e)
    {
        var dialog = new LoginWindow(Current.Name) { Owner = this };
        if (dialog.ShowDialog() == true) Current.Logins.Add(dialog.Result);
    }

    private void EditLogin(object sender, RoutedEventArgs e)
    {
        var login = (Login)((Button)sender).DataContext;
        var dialog = new LoginWindow(Current.Name, login) { Owner = this };
        if (dialog.ShowDialog() == true) Current.Logins[Current.Logins.IndexOf(login)] = dialog.Result;
    }

    private void RemoveLogin(object sender, RoutedEventArgs e) =>
        Current.Logins.Remove((Login)((Button)sender).DataContext);

    private void AddDrive(object sender, RoutedEventArgs e)
    {
        var used = _settings.Hosts.SelectMany(h => h.Shares).Select(s => s.Drive);
        var drive = Letters.Reverse().Except(used).FirstOrDefault();
        if (drive == null) MessageBox.Show(this, "All drive letters have been assigned.");
        else Current.Shares.Add(new Share { Drive = drive });
    }

    private void RemoveDrive(object sender, RoutedEventArgs e) =>
        Current.Shares.Remove((Share)((Button)sender).DataContext);

    private void Cancel(object sender, RoutedEventArgs e) => Close();

    private void Save(object sender, RoutedEventArgs e)
    {
        try { SettingsStore.Save(_settings); }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Unable to save settings", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        Close();
        Applied?.Invoke();
    }
}
