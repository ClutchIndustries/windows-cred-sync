using System.IO;
using System.Windows;
using Microsoft.Win32;

namespace WindowsCredSync;

public partial class CredentialsWindow
{
    private CancellationTokenSource? _run;
    private string _reportFileName = "";

    private async void RunOrCancel(object sender, RoutedEventArgs e)
    {
        if (_run == null) await RunAsync();
        else _run.Cancel();
    }

    private async Task RunAsync()
    {
        using var run = new CancellationTokenSource();
        _run = run;
        RunButton.Content = "Cancel test";
        UpdateActions();
        TestStatus.Text = "Checking connections…";
        Report.Clear();
        var report = new ConnectionDiagnostics(Updates.Installed.ToString());
        _reportFileName = $"Clutch-Cred-Sync-{report.Started:yyyyMMdd-HHmmss}.txt";
        try
        {
            report.Settings = SettingsStore.Read();
            var hosts = report.Settings.Hosts;
            if (hosts.Count == 0)
            {
                TestStatus.Text = "No connections to test";
                Report.Text = report.Format("No hosts configured");
                return;
            }
            var credentials = UserCredentials.Read();
            await Task.WhenAll(hosts.Select(async host =>
            {
                var result = await Sync.For(host).TestAsync(host, credentials, run.Token);
                run.Token.ThrowIfCancellationRequested();
                report.Results.Add(result.Host, result);
                TestStatus.Text = $"Checked {report.Results.Count} of {hosts.Count} hosts";
            }));
            run.Token.ThrowIfCancellationRequested();
            TestStatus.Text = $"{report.Passed} of {hosts.Count} hosts passed";
            Report.Text = report.Format("Completed");
        }
        catch (OperationCanceledException) when (run.IsCancellationRequested)
        {
            TestStatus.Text = "Test canceled";
            Report.Text = report.Format("Canceled");
        }
        catch (Exception ex)
        {
            TestStatus.Text = "Could not finish testing";
            Report.Text = report.Format("Failed", ex.Message);
        }
        finally
        {
            _run = null;
            Report.ScrollToHome();
            RunButton.Content = "Test again";
            UpdateActions();
        }
    }

    private void CopyReport(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Report.Text); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not copy report"); }
    }

    private void ExportReport(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Export diagnostic report",
            FileName = _reportFileName,
            DefaultExt = ".txt",
            Filter = "Text files (*.txt)|*.txt"
        };
        try
        {
            if (dialog.ShowDialog(this) == true) File.WriteAllText(dialog.FileName, Report.Text);
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not export report"); }
    }
}
