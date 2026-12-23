using System.Windows;

namespace WindowsCredSync;

public partial class LoginWindow : Window
{
    private readonly Login? _existing;
    private readonly Host? _configuredHost;
    private readonly UserCredentials? _credentials;
    private readonly UserCredential? _saved;
    public Login Result { get; private set; } = null!;

    public LoginWindow(string host, Login? existing = null)
    {
        InitializeComponent();
        if (!string.IsNullOrWhiteSpace(host)) Heading.Text = $"Credential for {host.Trim()}";
        _existing = existing;
        LoginName.Text = existing?.Name ?? "";
        Smb.IsChecked = existing?.Includes(CredentialUse.SMB) ?? false;
        Rdp.IsChecked = existing?.Includes(CredentialUse.RDP) ?? false;
        WindowsUse.IsChecked = existing?.Includes(CredentialUse.Windows) ?? false;
        Generic.IsChecked = existing?.Includes(CredentialUse.Generic) ?? false;
        WindowsTarget.Text = existing?.WindowsTarget ?? "";
        GenericTarget.Text = existing?.GenericTarget ?? "";
    }

    internal LoginWindow(Host host, Login login, UserCredentials credentials) : this(host.Name, login)
    {
        _configuredHost = host;
        _credentials = credentials;
        _saved = credentials.Get(login.Key(host.Name));
        Title = "Clutch Cred Sync";
        Heading.Text = $"Sign in to {host.Name}";
        RequirementEditor.Visibility = Visibility.Collapsed;
        ManagedTarget.Text = login.Name;
        ManagedHint.Text = $"Used for {login.Description}." +
            (login.Includes(CredentialUse.SMB) && host.Shares.Count > 0 ? " Skipping disables this host’s drives." : "");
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
            var uses = CredentialUse.None;
            if (Smb.IsChecked == true) uses |= CredentialUse.SMB;
            if (Rdp.IsChecked == true) uses |= CredentialUse.RDP;
            if (WindowsUse.IsChecked == true) uses |= CredentialUse.Windows;
            if (Generic.IsChecked == true) uses |= CredentialUse.Generic;
            Result = new Login(_existing?.Id ?? Guid.NewGuid().ToString("N"), LoginName.Text.Trim(), uses,
                WindowsUse.IsChecked == true ? WindowsTarget.Text.Trim() : "",
                Generic.IsChecked == true ? GenericTarget.Text.Trim() : "");
            Result.Validate();
            DialogResult = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, _credentials == null ? "Check credential" : "Check your sign-in", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
