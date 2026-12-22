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
        Heading.Text = $"Sign in to {host.Name}";
        RequirementEditor.Visibility = Visibility.Collapsed;
        ManagedTarget.Text = login.Label;
        ManagedHint.Text = login.Service switch
        {
            Service.SMB => $"Enter your user name for {host.Name}. If you skip, we won't connect its shared drives.",
            _ => "Use the account your administrator gave you for this connection."
        };
        Secret.Visibility = SkipButton.Visibility = Visibility.Visible;
        DoneButton.Content = "Save";
        User.Text = _saved?.Username ?? "";
        PasswordHint.Text = _saved == null ? "Saved only for your Windows account." : "Leave blank to keep your saved password.";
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
        TargetPanel.Visibility = service is Service.Windows or Service.Generic
            ? Visibility.Visible : Visibility.Collapsed;
        TargetLabel.Text = "Credential Manager target";
        Target.Text = service == _existing?.Service ? _existing.Target : "";
        Hint.Text = service switch
        {
            Service.SMB => $"Windows network credential for {_host}. Used to map this host’s drives.",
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
                    MessageBox.Show(this, $"The app saved your sign-in, but Windows couldn't update it. Choose Apply to try again.\n\n{error}",
                        "Sign-in saved in the app", MessageBoxButton.OK, MessageBoxImage.Warning);
                DialogResult = true;
                return;
            }
            var service = (Service)Kind.SelectedItem;
            string target = Target.Text.Trim();
            if (TargetPanel.Visibility == Visibility.Visible && target.Length == 0)
                throw new ArgumentException("Enter a credential target.");
            Result = new Login(service, target);
            DialogResult = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, _credentials == null ? "Check credential" : "Check your sign-in", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
