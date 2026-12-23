using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace WindowsCredSync;

internal static class LmhostsFile
{
    private static readonly SemaphoreSlim Writer = new(1);
    private static readonly string FileName = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "lmhosts");
    private const string Marker = "#PRE # WindowsCredSync";

    private static string Read()
    {
        var file = new FileInfo(FileName);
        if (file.LinkTarget != null || file.Exists && file.Length > 4 * 1024 * 1024)
            throw new InvalidDataException("Cannot manage a linked or oversized LMHOSTS file.");
        // Latin-1 round-trips every byte of existing comments and entries.
        return file.Exists ? Encoding.Latin1.GetString(File.ReadAllBytes(FileName)) : "";
    }

    internal static string DescribeEntry(string name)
    {
        try { return ManagedEntry(Read(), name); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return "Could not read managed entry";
        }
    }

    internal static string ManagedEntry(string contents, string name)
    {
        // Report only this host's own managed entry, never manual lines or other hosts.
        string? entry = null;
        string suffix = $"\t{name}\t{Marker}";
        foreach (var line in contents.AsSpan().EnumerateLines())
        {
            int tab = line.IndexOf('\t');
            if (tab < 1 || !line[tab..].TrimEnd().Equals(suffix, StringComparison.OrdinalIgnoreCase))
                continue;
            if (entry != null) return "Multiple managed entries";
            entry = line[..tab].ToString();
        }
        return entry == null ? "Absent" : Lmhosts.IsAddress(entry) ? entry : "Invalid address";
    }

    internal static string Edit(string original, Host[] approved, string? name = null, string? ip = null)
    {
        bool Allowed(string host, string address) => approved.Any(h =>
            h.UseLmhosts && h.Name.Equals(host, StringComparison.OrdinalIgnoreCase) &&
            h.Methods.Any(m => h.Allows(m) && (m.Ip == "" ? m.Allowed.Length == 0 || m.Allowed.Contains(address) : m.Ip == address)));
        if (ip != null && (name == null || !Allowed(name, ip) || !Lmhosts.IsAddress(ip)))
            throw new InvalidDataException("Invalid managed name or IPv4 address.");

        if (original.Contains('\0')) throw new InvalidDataException("Unsupported name file encoding.");
        var output = new StringBuilder();
        bool unchanged = false;
        foreach (var line in Regex.Split(original, @"(?<=\n)"))
        {
            string text = line.StartsWith("\u00ef\u00bb\u00bf", StringComparison.Ordinal) ? line[3..] : line;
            var columns = text.Split('#', 2)[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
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
                else if (ip != null && columns.Skip(1).Contains(name, StringComparer.OrdinalIgnoreCase))
                    throw new InvalidDataException($"A manual LMHOSTS entry already owns {name}.");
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

    internal static async Task ApplyAsync(Host? host = null, Selection? selected = null,
        CancellationToken token = default, bool clear = false)
    {
        await Writer.WaitAsync(token);
        try
        {
            Host[] approved = clear ? [] : SettingsStore.Read().Hosts.ToArray();
            if (host != null && !approved.Any(h => h.Name == host.Name && h.Revision == host.Revision))
                throw new InvalidDataException("Machine settings changed during selection.");
            string before = Read();
            string after = Edit(before, approved, host?.Name, host?.UseLmhosts == true ? selected?.Destination.Ip : null);
            if (before == after) return;
            token.ThrowIfCancellationRequested();
            Write(FileName, after);
            try { await ReloadAsync(); }
            catch
            {
                Write(FileName, before);
                await ReloadAsync();
                throw;
            }
        }
        finally { Writer.Release(); }
    }

    private static void Write(string fileName, string contents)
    {
        string temp = Path.Combine(Path.GetDirectoryName(fileName)!, Path.GetRandomFileName());
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                stream.Write(Encoding.Latin1.GetBytes(contents));
            if (File.Exists(fileName)) File.Replace(temp, fileName, null);
            else File.Move(temp, fileName);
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
