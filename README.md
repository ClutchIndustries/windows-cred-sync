# Windows Cred Sync

Windows Cred Sync refreshes network credentials and maps drives at sign-in on Windows 11. Administrators configure the computer. Each user supplies their own credentials.

## Install and configure

1. Quit the tray app before updating. Run the x64 MSI from [GitHub Releases](https://github.com/clutchindustries/windows-cred-sync/releases), choose **Install** and approve installation of the app and Windows service. Select **Finish** to open settings.
2. Choose **Machine settings (admin)**. Add a host and enter its computer name. Use **Alternative name** for another route to the same server, such as a VPN name. Sync tries the names in order and uses the first verified name for host-based credentials and drives.
3. For NetBIOS, use a short name. Add optional IPv4 addresses and use **Up** and **Down** to set priority. The service pins the first address that answers ping in LMHOSTS. If none answers or the list is empty, it removes its override and allows local resolution. An ICMP block can cause this fallback.
4. For DNS-only names, clear NetBIOS verification. Leave the address list empty for dynamic addresses. If you list addresses, every Windows result must be on the list.
5. If a name requires WireGuard, enter its tunnel. Automatic activation requires an [installed tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md) and permission to start it. The app checks the adapter state.
6. Add credential requirements and drives. Enter paths relative to the server, such as `Data\Reports`. Adding a drive requires SMB credentials. SQL targets use `host:port` for clients that consult Windows credentials. Choose **Save for all users**, then **Apply** in the user window.

## Sign in and sync

Run the tray app as the signed-in user. Each new credential requirement prompts for **Save** or **Skip**. Both choices are remembered. Double-click the tray icon and choose **Change** to revise a choice, then **Apply**. Only an administrator can change the SQL port in machine settings. Skipping SMB or failing to save the SMB credential skips that host’s drive mappings.

Sync replaces matching Windows Credential Manager entries. It leaves unrelated drives and open files alone. New mappings last for the session. Mapping drives restarts Explorer and may close folder windows. Use **Reapply Mapping** after changing networks. The tray shows the last result, with gray for idle, yellow for working, green for success and red for errors.

## Diagnose name resolution

Double-click the tray icon and choose **Test connections**. The report checks every saved name without changing credentials, drives, tunnels or LMHOSTS. **Copy report** includes computer names and IP addresses. Review it before sharing.

NetBIOS verification requires one Windows IPv4 address. If the [NetBIOS cache](https://learn.microsoft.com/windows-server/administration/windows-commands/nbtstat) has no entry for the name, sync queries that address directly and checks the computer name it reports. Conflicting addresses block sync. For a failed lookup, check the short name, active network, and whether both devices support NetBIOS over TCP/IP.

## Storage and maintenance

Machine settings are stored under `HKLM\SOFTWARE\Clutch Industries\Windows Cred Sync`. The service accepts refresh requests for administrator-configured names. It preserves unrelated LMHOSTS entries and reports conflicting manual entries.

Credentials and skips are stored in `%APPDATA%\ClutchFrontier\WindowsCredSync\credentials.dat` with [current-user DPAPI](https://learn.microsoft.com/dotnet/api/system.security.cryptography.protecteddata). Keep access to the original Windows profile.

Setup attempts to remove the previous per-user MSI for the current account. Other accounts clean up their own installations at sign-in. An administrator can import the layout from their previous `config.dat` when configuring an empty machine. Each user’s matching credentials are read from their own previous file until they save a new credentials file.

Rerun the same MSI to **Repair** or **Uninstall**. Uninstall removes the app, service, startup registration and managed LMHOSTS entries. Machine configuration, user files, Windows credentials and mapped drives remain.

## Build and release

On Ubuntu with the .NET 10 SDK and `wixl` with its UI extension, run `bash installer/build.sh v1.2.3` to publish both executables and the machine-wide MSI.

Push a tag in the form `vN.N.N` to [publish the MSI to GitHub Releases](.github/workflows/release.yml). Use decimal numbers without leading zeros. The [build script](installer/build.sh) checks the version limits for .NET and Windows Installer.
