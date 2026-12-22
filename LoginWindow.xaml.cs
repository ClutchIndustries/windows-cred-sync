using System.Windows;
using System.Windows.Controls;

namespace WindowsCredSync;

public partial class LoginWindow : Window
{
    private readonly string _host;
    private readonly Login? _existing;
    public Login Result { get; private set; } = null!;

    public LoginWindow(string host, Login? existing = null)
    {
        InitializeComponent();
        _host = string.IsNullOrWhiteSpace(host) ? "HOST" : host.Trim();
        _existing = existing;
        Kind.ItemsSource = Enum.GetValues<Service>();
        Kind.SelectedItem = existing?.Service ?? Service.SMB;
        User.Text = existing?.Username ?? "";
        PasswordHint.Text = existing == null ? "Protected for your Windows account." : "Leave blank to keep the saved password.";
    }

    private void ServiceChanged(object sender, SelectionChangedEventArgs e)
    {
        if (Kind.SelectedItem is not Service service) return;
        TargetPanel.Visibility = service is Service.SQL or Service.Windows or Service.Generic
            ? Visibility.Visible : Visibility.Collapsed;
        TargetLabel.Text = service == Service.SQL ? "TCP port" : "Credential Manager target";
        Target.Text = service == _existing?.Service ? _existing.Target : service == Service.SQL ? "1433" : "";
        Hint.Text = service switch
        {
            Service.SMB => $"Windows network credential for {_host}. Used to map this host’s drives.",
            Service.SQL => $"Windows authentication for {_host}:port. SQL logins require client support.",
            Service.RDP => $"Remote Desktop credential for TERMSRV/{_host}.",
            Service.Windows => "Enter the exact Windows network target, such as a server alias.",
            _ => "Enter the exact target your application uses to read generic credentials."
        };
    }

    private void Done(object sender, RoutedEventArgs e)
    {
        try
        {
            var service = (Service)Kind.SelectedItem;
            string target = Target.Text.Trim();
            if (User.Text.Trim().Length == 0) throw new ArgumentException("Enter a user name.");
            if (TargetPanel.Visibility == Visibility.Visible && target.Length == 0)
                throw new ArgumentException("Enter a credential target or port.");
            if (service == Service.SQL)
            {
                if (!ushort.TryParse(target, out var port) || port == 0)
                    throw new ArgumentException("Enter a port from 1 through 65535.");
                target = port.ToString();
            }
            using var password = Password.SecurePassword;
            var blob = password.Length == 0 && _existing != null ? _existing.ProtectedPassword : WindowsNetwork.Protect(password);
            Result = new Login(service, target, User.Text.Trim(), blob);
            Password.Clear();
            DialogResult = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Check credential", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
