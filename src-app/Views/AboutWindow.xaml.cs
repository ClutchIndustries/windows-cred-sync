using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Navigation;

namespace WindowsCredSync;

internal partial class AboutWindow : Window
{
    private const string Repository = "ClutchIndustries/windows-cred-sync";
    private static readonly HttpClient Client = new()
    {
        Timeout = TimeSpan.FromSeconds(8),
        DefaultRequestHeaders = { { "User-Agent", "WindowsCredSync" }, { "Accept", "application/vnd.github+json" } }
    };
    private sealed record Release([property: JsonPropertyName("tag_name")] string? Tag);

    internal AboutWindow()
    {
        InitializeComponent();
        Installed.Text = "v" + typeof(App).Assembly.GetName().Version!.ToString(3);
        RepositoryName.Text = $"github.com/{Repository}";
        GitHub.NavigateUri = new($"https://github.com/{Repository}");
        Releases.NavigateUri = new($"https://github.com/{Repository}/releases/latest");
    }

    private async void CheckRelease(object sender, RoutedEventArgs e)
    {
        using var stop = new CancellationTokenSource();
        Closed += Cancel;
        try
        {
            var release = await Client.GetFromJsonAsync<Release>(
                $"https://api.github.com/repos/{Repository}/releases/latest", stop.Token);
            Latest.Text = string.IsNullOrWhiteSpace(release?.Tag) ? "Unavailable" : release.Tag;
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            Latest.Text = "No release yet";
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException)
        {
            Latest.Text = "Unavailable";
        }
        finally { Closed -= Cancel; }

        void Cancel(object? sender, EventArgs e) => stop.Cancel();
    }

    private void OpenLink(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        try { Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true })?.Dispose(); }
        catch (Win32Exception ex) { MessageBox.Show(this, ex.Message, Title); }
    }

    private void CloseAbout(object sender, RoutedEventArgs e) => Close();
}
