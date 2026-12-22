using System.ComponentModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Navigation;

namespace WindowsCredSync;

internal partial class AboutWindow : Window
{
    private readonly CancellationTokenSource _stop = new();
    private Updates.Installer? _update;

    internal AboutWindow()
    {
        InitializeComponent();
        Installed.Text = Updates.Installed.ToString();
        RepositoryName.Text = $"github.com/{Updates.Repository}";
        GitHub.NavigateUri = new($"https://github.com/{Updates.Repository}");
        Closed += (_, _) => _stop.Cancel();
    }

    private async void CheckRelease(object sender, RoutedEventArgs e)
    {
        await Updates.CheckAsync(refresh: true);
        if (_stop.IsCancellationRequested) return;
        Latest.Text = Updates.Latest?.Version.ToString() ?? "Unavailable";
        Releases.NavigateUri = Updates.Latest?.Page;
        _update = Updates.Available;
        if (_update == null) return;

        UpdateButton.Visibility = UpdateStatus.Visibility = Visibility.Visible;
        UpdateStatus.Text = (_update.Version.Suffix == null ? "" : "This prerelease is unsigned. ") +
            "The app will close when Windows Installer starts.";
    }

    private async void Install(object sender, RoutedEventArgs e)
    {
        if (_update == null || !UpdateButton.IsEnabled) return;
        UpdateButton.IsEnabled = false;
        CloseButton.Content = "Cancel";
        UpdateStatus.Text = "Downloading and verifying the installer…";
        try
        {
            await Updates.InstallAsync(_update, _stop.Token);
            Application.Current.Shutdown();
        }
        catch (Exception ex)
        {
            if (_stop.IsCancellationRequested) return;
            UpdateStatus.Text = $"Update failed. {ex.Message}";
            CloseButton.Content = "Close";
            UpdateButton.IsEnabled = true;
        }
    }

    private void OpenLink(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        try { Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true })?.Dispose(); }
        catch (Win32Exception ex) { MessageBox.Show(this, ex.Message, Title); }
    }

    private void CloseAbout(object sender, RoutedEventArgs e) => Close();
}
