using System.Windows;

namespace WindowsCredSync;

internal partial class ExplorerRestartWindow : Window
{
    internal ExplorerRestartWindow() => InitializeComponent();

    internal async Task RestartAsync(CancellationToken token)
    {
        var rendered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        ContentRendered += (_, _) => rendered.TrySetResult();
        bool finished = false;
        Closing += (_, e) => e.Cancel = !finished && !token.IsCancellationRequested;
        try
        {
            Show();
            await rendered.Task.WaitAsync(token);
            await Task.Delay(TimeSpan.FromSeconds(2), token);
            // Restart Manager blocks while the shell closes. Keep the notice responsive.
            await Task.Run(Explorer.RestartAsync, token);
        }
        finally
        {
            finished = true;
            Close();
        }
    }
}
