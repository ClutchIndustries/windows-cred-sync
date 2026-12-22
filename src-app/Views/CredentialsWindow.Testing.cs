using System.Windows;

namespace WindowsCredSync;

public partial class CredentialsWindow
{
    private CancellationTokenSource? _run;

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
        TestStatus.Text = "Checking your connections…";
        Report.Clear();
        Results.Clear();
        void Log(string line) => Report.AppendText(line + Environment.NewLine);
        void Result(string line)
        {
            Results.AppendText(line + Environment.NewLine);
            Log(line);
        }
        try
        {
            Log($"Windows Cred Sync {typeof(App).Assembly.GetName().Version!.ToString(3)} · {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
            var settings = SettingsStore.Read();
            if (settings.Hosts.Count == 0)
            {
                TestStatus.Text = "No connections to test";
                Result("Ask your administrator to set up connections for this computer.");
                return;
            }
            TestStatus.Text = await ConnectionDiagnostics.RunAsync(settings, UserCredentials.Read(), Result, Log, run.Token);
        }
        catch (OperationCanceledException) when (run.IsCancellationRequested)
        {
            TestStatus.Text = "Test canceled";
            Result("Test canceled.");
        }
        catch (Exception ex)
        {
            TestStatus.Text = "Could not finish testing";
            Result("Try again or copy the report for your support team.");
            Log(ex.Message);
        }
        finally
        {
            _run = null;
            RunButton.Content = "Test again";
            UpdateActions();
        }
    }

    private void CopyReport(object sender, RoutedEventArgs e)
    {
        try { Clipboard.SetText(Report.Text); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Could not copy report"); }
    }
}
