using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

internal static class LmhostsFile
{
    private static readonly string FileName = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "lmhosts");
    private const string Marker = "#PRE # WindowsCredSync";

    internal static string Edit(string original, HostEndpoint[] approved, string? name = null, string? ip = null)
    {
        bool Allowed(string host, string address) => approved.Any(e =>
            e.Name.Equals(host, StringComparison.OrdinalIgnoreCase) && e.Addresses.Any(a => a.Ip == address));
        if (ip != null && (name == null || !Allowed(name, ip) || !Lmhosts.IsAddress(ip) ||
            !Regex.IsMatch(name, @"\A[A-Za-z0-9_][A-Za-z0-9_-]{0,14}\z")))
            throw new InvalidDataException("Invalid NetBIOS name or IPv4 address.");

        if (original.Contains('\0')) throw new InvalidDataException("Unsupported LMHOSTS encoding.");
        var output = new StringBuilder();
        bool unchanged = false;
        foreach (var line in Regex.Split(original, @"(?<=\n)"))
        {
            var columns = line.Split('#', 2)[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (columns.Length >= 2)
            {
                bool same = columns[1].Equals(name, StringComparison.OrdinalIgnoreCase);
                if (columns.Length == 2 && line.TrimEnd() == $"{columns[0]}\t{columns[1]}\t{Marker}")
                {
                    if (!Allowed(columns[1], columns[0])) continue;
                    if (same)
                    {
                        if (unchanged || ip != columns[0]) continue;
                        unchanged = true;
                    }
                }
                else if (same) throw new InvalidDataException("An existing LMHOSTS entry already owns this name.");
            }
            output.Append(line);
        }
        if (name != null && ip != null && !unchanged)
        {
            if (output.Length > 0 && output[^1] != '\n') output.Append("\r\n");
            output.Append($"{ip}\t{name}\t{Marker}\r\n");
        }
        return output.ToString();
    }

    internal static async Task ApplyAsync(HostEndpoint[] approved, string? name = null, string? ip = null)
    {
        var file = new FileInfo(FileName);
        if (file.LinkTarget != null || (file.Exists && file.Length > 4 * 1024 * 1024))
            throw new InvalidDataException("Cannot manage a linked or oversized LMHOSTS file.");
        // Latin-1 round-trips every byte of existing comments and entries.
        string before = file.Exists ? Encoding.Latin1.GetString(File.ReadAllBytes(FileName)) : "";
        string after = Edit(before, approved, name, ip);
        if (before == after) return;
        Write(after);
        try { await ReloadAsync(); }
        catch
        {
            Write(before);
            await ReloadAsync();
            throw;
        }
    }

    private static void Write(string contents)
    {
        string temp = Path.Combine(Path.GetDirectoryName(FileName)!, Path.GetRandomFileName());
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                stream.Write(Encoding.Latin1.GetBytes(contents));
            if (File.Exists(FileName)) File.Replace(temp, FileName, null);
            else File.Move(temp, FileName);
        }
        finally { File.Delete(temp); }
    }

    private static async Task ReloadAsync()
    {
        using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "nbtstat.exe"), "/R")
        {
            UseShellExecute = false, CreateNoWindow = true
        }) ?? throw new IOException("Cannot start nbtstat.");
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8)); }
        catch (TimeoutException)
        {
            process.Kill();
            throw;
        }
        if (process.ExitCode != 0) throw new IOException("NetBIOS cache reload failed.");
    }
}
