# Clutch Cred Sync

Clutch Cred Sync keeps a stable computer name for applications and mapped drives as a Windows 11 laptop moves between networks. Administrators configure each host. Each user supplies their own credentials.

## Install and configure

1. Before updating, close **Admin settings**, then right-click the icon near the clock and choose **Quit**. Run the x64 MSI from [GitHub Releases](https://github.com/clutchindustries/windows-cred-sync/releases), choose **Install** and approve installation of the app and Windows service. Select **Finish** to open settings.
2. In **Admin settings**, enter the NetBIOS name applications use (up to 15 characters, no dots). **Manage LMHOSTS** pins that name to the selected IPv4 address. Keep the computer name stable to retain saved sign-ins and skips.
3. Add methods and use **Up** and **Down** to set priority. Leave **Switch immediately** unchecked to hold a working connection until it fails. Check it to switch on the first successful check of a higher priority method. Both policies try enabled methods in order when disconnected.
4. Under **Credentials**, choose where to use the host's single sign-in. Enter exact targets for Windows and Generic credentials. Leave all boxes clear if the host only needs name resolution.
5. Enable **Shared folders (SMB)** to configure **Network drives**. Enter paths relative to the server, such as `Data\Reports`. Choose **Save for all users**, then **Apply** in the user window.

### Choosing methods

| Method | What the administrator trusts |
| --- | --- |
| Cloudflare WARP | Windows routes the destination through the connected [CloudflareWARP adapter](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/configure/device-ips/). Configure private routing in Cloudflare. |
| WireGuard | Windows routes the destination through the named WireGuard adapter. Optionally allow the machine service to start the [installed tunnel service](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md). |
| Ping IP | A device answers ICMP ping at the configured address. |
| Fixed IP | With **Manage LMHOSTS** enabled, Sync pins the name to the configured IPv4 address without a lookup or ping, even offline. Use it as the only enabled method to keep the same address on every network. |
| Local NetBIOS Resolution | Each check uses a fresh UDP 137 broadcast for the [computer and file-server names](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-brws/0c773bdd-78e2-4d8b-8b3d-b7506849847b). Sync updates the LMHOSTS pin from the reply without consulting Windows name resolution. Group names and conflicting replies are rejected. |

Enter a tunnel's destination IP or leave it blank for name lookup. An alternative name can supply the lookup and credential target while drives use the primary name. Optional address restrictions apply to every answer. Sync checks for an unambiguous route before SMB access. Changing a name entry cannot select a different interface for the same IP.

Ping IP, Fixed IP and local lookups can select an unrelated device on another network with the same address or name. Enable only the methods you trust.

To block local discovery across all hosts, clear **Allow local NetBIOS discovery for all hosts** in **Admin settings** and save. Sync and diagnostics skip **Local NetBIOS Resolution** and use DNS or HOSTS for name checks. Sync never edits HOSTS. Windows SMB and other applications can resolve names independently.

For a WARP-only test, leave only **Cloudflare WARP** enabled on the host. With WARP disconnected, the host should show **Unavailable**.

## Sign in and sync

Run the tray app as the signed-in user. **Save** or **Skip** applies to all selected uses for that host. Click the icon near the clock and open **Credentials** to change a sign-in. Choose **Apply** to reconnect drives and return to **Status**. Drives stay disabled until you save the host's sign-in.

**Save** immediately updates [Windows Credential Manager](https://learn.microsoft.com/windows/win32/api/wincred/nf-wincred-credwritew) for your account, even offline. SMB and RDP entries cover each configured server name. Windows and Generic entries use the exact configured target. **Skip** leaves existing Windows entries untouched. Sign-in and **Apply** refresh saved entries before connection checks.

To open `\\server\share` directly in Explorer, save an SMB credential for that server name. A bare SMB user name uses the primary server's local account. Enter `DOMAIN\user` or a user principal name for a domain account.

Keep the tray app running for automatic checks on network changes and resume. Open **Status** to see the active method, destination and configured drives for each host. **Refresh connections** requests an immediate check. If no method qualifies, Sync reports **Unavailable**, removes its LMHOSTS pin and pauses drive operations until recovery. Sync leaves working drives at the correct location, unrelated drives and open files alone. New drives last for the session.

## Test connections

Open **Testing** and choose **Test connections** to check enabled methods without starting tunnels or changing name entries, drives or settings. When the result matches the live selection, Sync tries the saved SMB sign-in once in a separate session and checks each folder. After a rejected login, change the sign-in or test again to resume automatic attempts.

For a drive issue, reproduce it on **Status**, then run **Test connections** without quitting the tray app. Compare **Desktop drive mapping** with the separate SMB session. Windows can finish a drive operation after the check times out. If the report shows an operation in progress, run the test again once Windows returns to capture its error.

For SMB hosts using Local NetBIOS Resolution, Testing checks TCP port 445 on the discovered IPv4 address without signing in. This check does not affect selection. Windows still uses the named share for SMB. A reachable port alone cannot confirm share access.

Review host names, addresses, paths and errors before sharing. **Copy report** copies the displayed report to the clipboard. **Export report** saves the same text as a UTF-8 file.

## Storage and maintenance

The tray app and service read machine settings from `%ProgramData%\ClutchFrontier\WindowsCredSync\settings.json`. The service coordinates selection across sessions, preserves manual LMHOSTS entries and reports conflicts.

Credentials and skips are stored in `%APPDATA%\ClutchFrontier\WindowsCredSync\credentials.dat` with [current-user DPAPI](https://learn.microsoft.com/dotnet/api/system.security.cryptography.protecteddata). Keep access to the original Windows profile.

Rerun the same MSI to **Repair** or **Uninstall**. Uninstall removes the app, service, startup registration and managed name entries. Machine configuration, user files, Windows credentials and mapped drives remain.

## Build and release

Run `dotnet run --project tests/SelectionTests.csproj` for deterministic checks without a Windows network.

On Ubuntu with the .NET 10 SDK and `wixl` with its UI extension, run `bash build.sh v1.2.3` for an unsigned local build of both executables and the machine-wide MSI.

Push a tag such as `v1.2.3` for a signed [release](.github/workflows/release.yml) or `v1.2.3-rc.1` for an unsigned prerelease. The [build script](build.sh) validates tag and Windows Installer version limits. Verify a manual download with `sha256sum -c <installer>.msi.sha256` from the directory containing both files.

**About → Update** verifies the MSI before starting Windows Installer. Stable builds offer stable updates only. Prerelease builds also offer newer prereleases. Use a new tag for each build because Windows Installer treats prereleases and their final release as the same numeric version.

Stable releases require [timestamped signatures](.github/workflows/sign.yml) on both executables and the MSI. Keep the [signing environment](https://github.com/ClutchIndustries/windows-cred-sync/settings/environments) restricted to release tags. The shared Entra app needs a [federated credential](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims) for this repository and environment, with [signing permission](https://learn.microsoft.com/en-us/azure/artifact-signing/tutorial-assign-roles) scoped to the certificate profile.
