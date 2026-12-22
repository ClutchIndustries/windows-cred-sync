# Windows Cred Sync

A per-user Windows 11 tray app for refreshing network credentials and drive mappings at sign-in.

## Set up

1. Run the x64 MSI from [GitHub Releases](https://github.com/clutchindustries/windows-cred-sync/releases) as the signed-in user. Choose **Install**, then **Finish** to open settings. Elevated sessions can have different drive mappings.
2. Enter the computer name and its expected IPv4 address. Use a short name with NetBIOS verification enabled. For DNS-only environments, turn off the extra [NetBIOS check](https://learn.microsoft.com/windows-server/administration/windows-commands/nbtstat). Windows name resolution still has to return only the configured address.
3. Add credentials and drives. Enter share paths relative to the host, such as `Data\Reports`. Apply replaces matching Credential Manager entries. SQL targets use `host:port` for clients that consult Windows credentials. [SQL Server authentication](https://learn.microsoft.com/sql/database-engine/configure-windows/logging-in-to-sql-server) requires client support for a SQL login.
4. If a VPN is required, enter the WireGuard tunnel name. Automatic activation needs an [installed tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md) and permission to start it. The app checks the adapter state, not the peer handshake.
5. Choose **Save and apply**. Keep **Start at Windows sign-in** enabled for automatic sync. If you move the executable, run it from the new location and save again to update the [per-user startup entry](https://learn.microsoft.com/windows/win32/setupapi/run-and-runonce-registry-keys).

The tray indicator is gray before setup, yellow during sync, green on success and red when attention is needed. Double-click to review results. Use **Reapply Mapping** after reconnecting. Status reflects the last run, not continuous connectivity.

The app skips hosts that fail verification. It leaves unrelated drives and connections with open files alone. New mappings last for the session. Successful mappings trigger one desktop Explorer restart, which may close folder windows. Removing an item from sync leaves existing credentials and mappings in Windows.

## Storage and removal

The entire configuration at `%APPDATA%\ClutchFrontier\WindowsCredSync\config.dat` is encrypted with [current-user DPAPI](https://learn.microsoft.com/dotnet/api/system.security.cryptography.protecteddata). Keep access to the original Windows profile. If the file cannot be decrypted, the app leaves it untouched.

Quit from the tray before running setup again. Run the same MSI to **Repair** or **Uninstall**, or a newer MSI to upgrade. Repair restores the app and shortcut and honors your saved sign-in preference. Uninstall removes the app, its shortcut and its sign-in entry. Delete the configuration file and remove any unwanted Windows credentials and mapped drives separately.

For a portable copy, disable sign-in launch, save, quit from the tray and delete the executable.

## Build and release

With the .NET 10 SDK, publish a standalone x64 executable into `publish`.

```sh
dotnet publish -c Release --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o publish
```

To build the executable and per-user MSI locally on Ubuntu with the .NET 10 SDK and `wixl` with its UI extension, run `bash installer/build.sh v1.2.3`.

Push a tag in the form `vN.N.N` to [publish the MSI to GitHub Releases](.github/workflows/release.yml). Use decimal numbers without leading zeros. The [build script](installer/build.sh) checks the version limits for .NET and Windows Installer.
