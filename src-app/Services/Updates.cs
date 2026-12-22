using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WindowsCredSync;

internal sealed record ReleaseVersion(Version Number, string? Suffix) : IComparable<ReleaseVersion>
{
    public override string ToString() => Suffix == null ? $"v{Number}" : $"v{Number}-{Suffix}";

    internal static ReleaseVersion? Parse(string? tag)
    {
        if (tag is not ['v', ..]) return null;
        var parts = tag[1..].Split('-', 2);
        if (!Version.TryParse(parts[0], out var number) ||
            number is not { Major: <= 255, Minor: <= 255, Build: >= 0 and <= 65534, Revision: -1 } ||
            number.ToString() != parts[0]) return null;
        if (parts.Length == 1) return new(number, null);
        foreach (var id in parts[1].Split('.'))
        {
            if (id.Length == 0 || id.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-') ||
                (id.Length > 1 && id[0] == '0' && id.All(char.IsAsciiDigit))) return null;
        }
        return new(number, parts[1]);
    }

    public int CompareTo(ReleaseVersion? other)
    {
        if (other == null) return 1;
        int order = Number.CompareTo(other.Number);
        if (order != 0) return order;
        if (Suffix == null) return other.Suffix == null ? 0 : 1;
        if (other.Suffix == null) return -1;

        // SemVer compares numeric identifiers by value, before nonnumeric identifiers.
        var left = Suffix.Split('.');
        var right = other.Suffix.Split('.');
        for (int i = 0; i < Math.Min(left.Length, right.Length); i++)
        {
            if (left[i] == right[i]) continue;
            bool a = left[i].All(char.IsAsciiDigit), b = right[i].All(char.IsAsciiDigit);
            if (a != b) return a ? -1 : 1;
            if (a && left[i].Length != right[i].Length) return left[i].Length.CompareTo(right[i].Length);
            return string.CompareOrdinal(left[i], right[i]);
        }
        return left.Length.CompareTo(right.Length);
    }
}

internal static class Updates
{
    internal const string Repository = "ClutchIndustries/windows-cred-sync";
    private const string Product = "WindowsCredSync";

    private static readonly HttpClient Client = new()
    {
        Timeout = TimeSpan.FromMinutes(10),
        DefaultRequestHeaders = { { "User-Agent", Product } }
    };
    internal static readonly ReleaseVersion Installed = ReleaseVersion.Parse(
        "v" + typeof(Updates).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion)
        ?? new(Version.Parse(typeof(Updates).Assembly.GetName().Version!.ToString(3)), null);

    internal sealed record Asset(string Name, string State, long Size, string? Digest);
    internal sealed record Release([property: JsonPropertyName("tag_name")] string Tag,
        bool Draft, bool Prerelease, Asset?[]? Assets);
    internal sealed record Installer(ReleaseVersion Version, Asset Msi)
    {
        internal Uri Page => new($"https://github.com/{Repository}/releases/tag/{Version}");
    }

    internal static Installer? Select(Release release, ReleaseVersion installed)
    {
        if (release.Draft || release.Assets == null || ReleaseVersion.Parse(release.Tag) is not { } version ||
            release.Prerelease != (version.Suffix != null) || (release.Prerelease && installed.Suffix == null))
            return null;

        string name = $"{Product}-{version}-win-x64.msi";
        Asset? Uploaded(string file) => release.Assets.FirstOrDefault(a =>
            a is { State: "uploaded", Size: > 0 } && a.Name == file);
        return Uploaded(name) is { } msi && Uploaded(name + ".sha256") != null ? new(version, msi) : null;
    }

    internal static Installer? Latest { get; private set; }
    internal static Installer? Available => Latest?.Version.CompareTo(Installed) > 0 ? Latest : null;
    internal static event Action? Changed;
    private static Task? _check;
    private static DateTime _nextCheck;

    // The main window, tray and About dialog share one check on the UI thread.
    internal static Task CheckAsync(bool refresh = false)
    {
        if (_check is { IsCompleted: false }) return _check;
        if (!refresh && DateTime.UtcNow < _nextCheck) return Task.CompletedTask;
        return _check = ReadReleasesAsync();
    }

    private static async Task ReadReleasesAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Installer? newest = null;
        try
        {
            for (int page = 1; ; page++)
            {
                var releases = await Client.GetFromJsonAsync<Release?[]>(
                    $"https://api.github.com/repos/{Repository}/releases?per_page=100&page={page}", timeout.Token);
                if (releases == null) return;
                foreach (var release in releases)
                    if (release != null && Select(release, Installed) is { } candidate &&
                        candidate.Version.CompareTo(newest?.Version) > 0)
                        newest = candidate;
                if (releases.Length < 100) break;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or IOException)
        {
            // Keep a known update visible while offline.
            return;
        }
        _nextCheck = DateTime.UtcNow.AddMinutes(5);
        Latest = newest;
        Changed?.Invoke();
    }

    internal static void Verify(Asset msi, string checksum, long size, byte[] sha256)
    {
        string hash = Convert.ToHexStringLower(sha256);
        if (size != msi.Size || checksum.TrimEnd() != $"{hash}  {msi.Name}" ||
            (msi.Digest != null && !msi.Digest.Equals("sha256:" + hash, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("The installer failed SHA-256 verification. Please try again.");
    }

    internal static async Task InstallAsync(Installer update, CancellationToken cancellation)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellation);
        timeout.CancelAfter(TimeSpan.FromMinutes(10));
        var token = timeout.Token;
        string url = $"https://github.com/{Repository}/releases/download/{update.Version}/{update.Msi.Name}";
        string checksum = await Client.GetStringAsync(url + ".sha256", token);
        using var source = await Client.GetStreamAsync(url, token);
        var folder = Directory.CreateTempSubdirectory(Product + "-");
        string path = Path.Combine(folder.FullName, update.Msi.Name);
        try
        {
            await using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, 81920, FileOptions.Asynchronous))
                await source.CopyToAsync(output, token);

            await using var file = File.OpenRead(path);
            Verify(update.Msi, checksum, file.Length, await SHA256.HashDataAsync(file, token));

            token.ThrowIfCancellationRequested();
            using var installer = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
            {
                ArgumentList = { "/i", path, "/norestart" },
                WorkingDirectory = folder.FullName
            }) ?? throw new InvalidOperationException("Windows Installer could not start.");
        }
        catch
        {
            try { File.Delete(path); folder.Delete(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            throw;
        }
    }
}
