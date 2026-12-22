# Windows Cred Sync

Windows Cred Sync refreshes network credentials and maps drives at sign-in on Windows 11. Administrators configure the computer. Each user supplies their own credentials.

## Install and configure

1. Quit the tray app before updating. Run the x64 MSI from [GitHub Releases](https://github.com/clutchindustries/windows-cred-sync/releases), choose **Install** and approve installation of the app and Windows service. Select **Finish** to open settings.
2. Choose **Admin settings**. Add a host and enter its computer name. Use **Alternative name** for another route to the same server, such as a VPN name. Sync tries the names in order and uses the first verified name for drives.
3. Leave the address list empty to use Windows name resolution. To pin a short name, enable **Manage LMHOSTS for pinned addresses** and use **Up** and **Down** to set priority. The service pins the first address that answers ping. If none answers, it removes its override and uses Windows name resolution.
4. To restrict a name to a list of allowed IPv4 addresses, clear the LMHOSTS option and enter the addresses. Every Windows result must be on the list.
5. If a name requires WireGuard, enter its tunnel. Automatic activation requires an [installed tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md) and permission to start it. The app checks the adapter state.
6. Add credential requirements and drives. Enter paths relative to the server, such as `Data\Reports`. Adding a drive requires SMB credentials. Choose **Save for all users**, then **Apply** in the user window.

## Sign in and sync

Run the tray app as the signed-in user. Each new sign-in prompts for **Save** or **Skip**. Both choices are remembered. Click the icon near the clock and choose **Change** to revise a choice, then **Apply**. Skipping shared folders or failing to save that sign-in skips the associated drives.

**Save** immediately updates [Windows Credential Manager](https://learn.microsoft.com/windows/win32/api/wincred/nf-wincred-credwritew) for your account, even offline. SMB and RDP entries cover each configured server name. Windows and Generic entries use the exact configured target. **Skip** leaves existing Windows entries untouched. Sign-in and **Apply** refresh saved entries before connection checks.

To open `\\server\share` directly in Explorer, save an SMB credential for that server name. A bare SMB user name uses the primary server's local account. Enter `DOMAIN\user` or a user principal name for a domain account.

After changing networks, right-click the icon and choose **Refresh connections**. Sync leaves working drives at the correct location, unrelated drives and open files alone. New drives last for the session. When a drive is added or reconnected, a notice appears before File Explorer restarts. Open folder windows may close.

## Test connections

Click the icon near the clock and choose **Test connections**. The test checks every name and tries each saved shared folder sign-in once using the first eligible name. It leaves drives and settings unchanged. **Technical details** and **Copy report** include network names, addresses and error messages. Review the report before sharing.

SMB checks use a separate Windows network session and try to open each configured folder.

Without an active pin or an explicit address list, any successful Windows name lookup is sufficient. An active pin requires Windows to return only the pinned address.

## Storage and maintenance

The tray app and service read machine settings from `%ProgramData%\ClutchFrontier\WindowsCredSync\settings.json`. Use **Admin settings** to configure an empty machine. The service accepts refresh requests for administrator-configured names. It preserves unrelated LMHOSTS entries and reports conflicting manual entries.

Credentials and skips are stored in `%APPDATA%\ClutchFrontier\WindowsCredSync\credentials.dat` with [current-user DPAPI](https://learn.microsoft.com/dotnet/api/system.security.cryptography.protecteddata). Keep access to the original Windows profile.

Setup attempts to remove the previous per-user MSI for the current account. Other accounts clean up their own installations at sign-in. Each user’s matching credentials are read from their own previous `config.dat` until they save a new credentials file.

Rerun the same MSI to **Repair** or **Uninstall**. Uninstall removes the app, service, startup registration and managed LMHOSTS entries. Machine configuration, user files, Windows credentials and mapped drives remain.

## Build and release

On Ubuntu with the .NET 10 SDK and `wixl` with its UI extension, run `bash build.sh v1.2.3` for an unsigned local build of both executables and the machine-wide MSI.

Push a tag in the form `vN.N.N` to [publish the MSI to GitHub Releases](.github/workflows/release.yml). Use decimal numbers without leading zeros. The [build script](build.sh) checks the version limits for .NET and Windows Installer.

Releases require [timestamped signatures](.github/workflows/sign.yml) on both executables and the MSI. Keep the [signing environment](https://github.com/ClutchIndustries/windows-cred-sync/settings/environments) restricted to release tags. The shared Entra app needs a [federated credential](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) for this repository and environment, with [signing permission](https://learn.microsoft.com/en-us/azure/artifact-signing/tutorial-assign-roles) scoped to the certificate profile.
