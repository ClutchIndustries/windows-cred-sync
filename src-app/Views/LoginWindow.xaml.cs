using System.Windows;

namespace WindowsCredSync;

public partial class LoginWindow : Window
{
    private readonly Host _host;
    private readonly UserCredentials _credentials;
    private readonly UserCredential? _saved;

    internal LoginWindow(Host host, UserCredentials credentials)
    {
        InitializeComponent();
        _host = host;
        _credentials = credentials;
        _saved = credentials.Get(host.CredentialKey);
        Heading.Text = host.CredentialName;
        ManagedHint.Text = $"Used for {host.Credential.Description}." +
            (host.Shares.Count > 0 ? " Skipping disables this host’s drives." : "");
        User.Text = _saved?.Username ?? "";
        PasswordHint.Text = _saved == null ? "Saved only for your Windows account." : "Leave blank to keep your saved password.";
        Loaded += (_, _) => User.Focus();
    }

    private void Skip(object sender, RoutedEventArgs e)
    {
        try
        {
            _credentials.Save(_host, null);
            Password.Clear();
            DialogResult = true;
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not save your choice"); }
    }

    private void Save(object sender, RoutedEventArgs e)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(User.Text)) throw new ArgumentException("Enter a user name.");
            using var password = Password.SecurePassword;
            var blob = password.Length == 0 && _saved != null ? _saved.ProtectedPassword : WindowsNetwork.Protect(password);
            var value = new UserCredential(User.Text.Trim(), blob);
            string? error = _credentials.Save(_host, value);
            Password.Clear();
            if (error != null)
                MessageBox.Show(this, $"The app saved your sign-in, but Windows couldn't update it. Choose Apply to try again.\n\n{error}",
                    "Sign-in saved in the app", MessageBoxButton.OK, MessageBoxImage.Warning);
            DialogResult = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Check your sign-in", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }
}
