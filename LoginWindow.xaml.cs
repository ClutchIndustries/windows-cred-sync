using System.Windows;
using System.Windows.Controls;

namespace WindowsCredSync;

public partial class LoginWindow : Window
{
    private readonly string _host;
    private readonly Login? _existing;
    private readonly Host? _configuredHost;
    private readonly UserCredentials? _credentials;
    private readonly UserCredential? _saved;
    public Login Result { get; private set; } = null!;

    public LoginWindow(string host, Login? existing = null)
    {
        InitializeComponent();
        _host = string.IsNullOrWhiteSpace(host) ? "HOST" : host.Trim();
        _existing = existing;
        Kind.ItemsSource = Enum.GetValues<Service>();
        Kind.SelectedItem = existing?.Service ?? Service.SMB;
    }

    internal LoginWindow(Host host, Login login, UserCredentials credentials) : this(host.Name, login)
    {
        _configuredHost = host;
        _credentials = credentials;
        _saved = credentials.Get(login.Key(host.Name));
        Title = "Windows Cred Sync";
        Heading.Text = $"Your credentials for {host.Name}";
        RequirementEditor.Visibility = Visibility.Collapsed;
        ManagedTarget.Text = $"{login.Service} · {string.Join(", ", login.Targets(host))}";
        ManagedHint.Text = login.Service switch
        {
            Service.SQL => $"TCP port {login.Target} is set by your administrator.",
            Service.SMB => $@"A bare user name uses {host.Name.Split('.')[0]}\user. Skipping SMB skips drive mappings.",
            _ => "Your administrator sets the credential target."
        };
        Secret.Visibility = SkipButton.Visibility = Visibility.Visible;
        DoneButton.Content = "Save";
        User.Text = _saved?.Username ?? "";
        PasswordHint.Text = _saved == null ? "Protected for your Windows account." : "Leave blank to keep the saved password.";
        Loaded += (_, _) => User.Focus();
    }

    private void Skip(object sender, RoutedEventArgs e)
    {
        try
        {
            _credentials!.Save(_configuredHost!, _existing!, null);
            Password.Clear();
            DialogResult = true;
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not save your choice"); }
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
            if (_credentials != null)
            {
                if (string.IsNullOrWhiteSpace(User.Text)) throw new ArgumentException("Enter a user name.");
                using var password = Password.SecurePassword;
                var blob = password.Length == 0 && _saved != null ? _saved.ProtectedPassword : WindowsNetwork.Protect(password);
                var value = new UserCredential(User.Text.Trim(), blob);
                string? error = _credentials.Save(_configuredHost!, _existing!, value);
                Password.Clear();
                if (error != null)
                    MessageBox.Show(this, $"Saved in Windows Cred Sync. Some Windows credentials could not be updated.\n\n{error}\n\nChoose Apply to retry.",
                        "Credential saved locally", MessageBoxButton.OK, MessageBoxImage.Warning);
                DialogResult = true;
                return;
            }
            var service = (Service)Kind.SelectedItem;
            string target = Target.Text.Trim();
            if (TargetPanel.Visibility == Visibility.Visible && target.Length == 0)
                throw new ArgumentException("Enter a credential target or port.");
            if (service == Service.SQL)
            {
                if (!ushort.TryParse(target, out var port) || port == 0)
                    throw new ArgumentException("Enter a port from 1 through 65535.");
                target = port.ToString();
            }
            Result = new Login(service, target);
            DialogResult = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Check credential", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
