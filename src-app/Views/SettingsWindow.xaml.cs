using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Navigation;

namespace WindowsCredSync;

public partial class SettingsWindow : Window
{
    private readonly Settings _settings;
    public static string[] Letters { get; } = Enumerable.Range('A', 26).Select(i => ((char)i).ToString()).ToArray();
    private Host Current => (Host)Hosts.SelectedItem;

    public SettingsWindow(Settings settings)
    {
        InitializeComponent();
        BuildVersion.Text = Updates.Installed.ToString();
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

    private void HostChanged(object sender, SelectionChangedEventArgs e)
    {
        Editor.Visibility = Hosts.SelectedItem == null ? Visibility.Collapsed : Visibility.Visible;
        UpdateDrives();
        Editor.ScrollToTop();
    }

    private void AddHost(object sender, RoutedEventArgs e)
    {
        var host = new Host();
        _settings.Hosts.Add(host);
        Hosts.SelectedItem = host;
        Hosts.ScrollIntoView(host);
        PrimaryConnection.Focus();
    }

    private void AddMethod(object sender, RoutedEventArgs e) => Current.Methods.Add(new());

    private int MethodIndex(object sender) =>
        Current.Methods.ToList().FindIndex(m => ReferenceEquals(m, ((Button)sender).DataContext));

    private void RemoveMethod(object sender, RoutedEventArgs e) => Current.Methods.RemoveAt(MethodIndex(sender));

    private void MoveMethod(object sender, RoutedEventArgs e)
    {
        var button = (Button)sender;
        var list = Current.Methods;
        int from = MethodIndex(sender);
        int to = from + int.Parse((string)button.Tag);
        if (to >= 0 && to < list.Count) list.Move(from, to);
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
        if (dialog.ShowDialog() != true) return;
        Current.Logins.Add(dialog.Result);
        UpdateDrives();
    }

    private void EditLogin(object sender, RoutedEventArgs e)
    {
        var login = (Login)((Button)sender).DataContext;
        var dialog = new LoginWindow(Current.Name, login) { Owner = this };
        if (dialog.ShowDialog() != true || !CanReplace(login, dialog.Result)) return;
        Current.Logins[Current.Logins.IndexOf(login)] = dialog.Result;
        UpdateDrives();
    }

    private void RemoveLogin(object sender, RoutedEventArgs e)
    {
        var login = (Login)((Button)sender).DataContext;
        if (!CanReplace(login, null)) return;
        Current.Logins.Remove(login);
        UpdateDrives();
    }

    private bool CanReplace(Login login, Login? replacement)
    {
        if (Current.Shares.Count == 0 || replacement?.Includes(CredentialUse.SMB) == true ||
            Current.Logins.Any(l => l != login && l.Includes(CredentialUse.SMB))) return true;
        MessageBox.Show(this, "Remove this host's drives or assign SMB to another credential first.", "SMB required");
        return false;
    }

    private void UpdateDrives()
    {
        var login = Current?.SmbLogin;
        DriveEditor.IsEnabled = login != null;
        DriveHint.Text = login == null ? "Enable SMB on a credential to configure network drives." :
            $@"Users must save {login.Name} to connect these drives. Enter a path such as Data\Reports.";
    }

    private void AddDrive(object sender, RoutedEventArgs e)
    {
        if (Current.SmbLogin == null) return;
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
        DialogResult = true;
    }
}
