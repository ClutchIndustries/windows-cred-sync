# Install and use Clutch Cred Sync

An administrator installs [Clutch Cred Sync](README.md) and configures servers for everyone on the computer. Each person [saves their own sign-in](#sign-in-and-connect) under their Windows account.

This guide maps `\\FILES01\Projects` to `S:`. Substitute your own server, share, and available drive letter.

## Install on Windows 11

1. From [GitHub Releases](https://github.com/ClutchIndustries/windows-cred-sync/releases), download the file ending in `-win-x64.msi`. Choose a signed stable release for everyday use. Prereleases are unsigned.
2. Run the MSI, select **Install**, and approve installation of the app and Windows service.
3. Select **Finish** to open Clutch Cred Sync. To reopen it later, click its icon near the clock.

If you're upgrading an existing installation, follow [Update or remove the app](#update-or-remove-the-app).

## Configure a server

1. Open **Admin settings** and approve the administrator prompt. Select an existing host or choose **+ Add host**.
2. Enter the computer name your applications use, such as `FILES01`. Keep it consistent to retain saved sign-ins and skipped prompts.
3. Enable **Manage LMHOSTS** to map that name to the selected IPv4 address. This requires a short NetBIOS name of up to 15 characters with no dots. Leave it off if you manage name resolution separately.
4. Choose a [connection method](#choose-a-connection-method). Use **+ Add method** for alternatives and **Up** or **Down** to set their priority.

<img src="docs/images/connections.png" width="708" alt="Connections settings for FILES01 with LMHOSTS management and Local NetBIOS Resolution enabled">

When disconnected, the app tries enabled methods from top to bottom. By default it keeps the current method until it fails. Enable **Switch immediately** to return to a higher priority method as soon as it becomes available.

### Choose a connection method

| Method | When to use it |
| --- | --- |
| **Local NetBIOS Resolution** | Find a short name on a trusted local network, even when DHCP changes its address. Each check broadcasts on UDP 137 for the [computer and file-server names](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-brws/0c773bdd-78e2-4d8b-8b3d-b7506849847b). The app rejects group names and conflicting replies. |
| **Cloudflare WARP** | Use a private route configured in Cloudflare. Windows must route the destination through the connected [CloudflareWARP adapter](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/configure/device-ips/). |
| **WireGuard** | Require Windows to route the destination through a named WireGuard adapter. You can allow the service to start the [installed tunnel](https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md). |
| **Ping IP** | Select a known IPv4 address only when a device there answers an ICMP ping. |
| **Fixed IP** | Pin an IPv4 address without a ping or lookup, even offline. To keep the same address on every network, enable **Manage LMHOSTS** and make this the only enabled method. |

For either tunnel, enter the destination IPv4 address or leave it blank for lookup. Under **Lookup name and address restrictions**, you can supply an alias for lookups and credentials, or limit accepted answers to a comma-separated list of IPv4 addresses. Drives use the primary computer name.

> [!IMPORTANT]
> Another network can have a different device with the same name or IP address. Enable local discovery, Ping IP, or Fixed IP only where you trust that choice. Changing a name entry cannot force Windows to use a particular network adapter.

To block local discovery machine-wide, clear **Allow local NetBIOS discovery for all hosts** and save. Sync and diagnostics skip Local NetBIOS Resolution and use DNS or HOSTS for name checks. The app never edits HOSTS. Windows and other applications can resolve names independently.

### Choose credentials and drives

1. Under **Credentials**, select the uses for this server's sign-in. Leave all boxes clear if you only need name resolution. **Shared folders (SMB)** and **Remote Desktop (RDP)** include all configured aliases. For **Windows target** or **Generic target**, enter the exact target the application uses.
2. To map the example drive, enable **Shared folders (SMB)**. Under **Network drives**, choose **+ Drive**, select `S`, and enter `Projects`. Use a path relative to the server, such as `Projects\Reports` for a subfolder.
3. Choose **Save for all users**.

<img src="docs/images/drives.png" width="708" alt="SMB enabled with the Projects share assigned to drive S in Admin settings">

## Sign in and connect

1. In your Windows account, open **Credentials** and choose **Apply**. The app prompts you for each new server that needs a sign-in. To edit a saved or skipped sign-in, choose **Change**.
2. Enter a user name and password. For SMB, a bare user name refers to a local account on the primary server. For a domain account, use `DOMAIN\user` or a user principal name.
3. Choose **Save** to update [Windows Credential Manager](https://learn.microsoft.com/windows/win32/api/wincred/nf-wincred-credwritew) immediately, even offline. **Skip** stops further prompts, leaves existing Windows entries untouched, and disables the app's drive mappings for that host.
4. After using **Change**, choose **Apply** to reconnect drives. Check **Status** for the selected method and drive count. In this example, open `S:` or `\\FILES01\Projects` in File Explorer.

Keep the tray app running for automatic checks after network changes and resume. **Start at Windows sign-in** launches it for each user. Sign-in and **Apply** refresh saved credentials before checking connections. Choose **Refresh connections** to check again on demand.

New drive mappings last for the Windows session. The app leaves working drives at the correct location, unrelated drives, and open files alone.

## Troubleshooting

Open **Testing** and choose **Test connections**. The test checks enabled methods without starting tunnels or changing name entries, drives, or settings. When the result matches the live selection, it tries the saved SMB sign-in once in a separate session and checks each folder.

| What you see | What to check |
| --- | --- |
| **Unavailable** | No method qualified. The app removes its managed entry and pauses drive operations until recovery. Check the network or tunnel, then choose **Refresh connections**. To isolate WARP, enable only Cloudflare WARP and confirm the host becomes unavailable when WARP disconnects. |
| **Fixed IP** is selected but a share won't open | The pin can stay in place offline. Check the name and route before troubleshooting sign-in. SMB access still requires an unambiguous route. |
| A drive is missing | Confirm you saved an SMB sign-in. Reproduce the issue on **Status**, then run the test without quitting the app. Compare **Desktop drive mapping** with the separate SMB session. If a Windows operation is still in progress, test again after it finishes. |
| Windows rejected the sign-in | Automatic attempts pause. Update the sign-in under **Credentials** or run the test again to retry. |
| TCP port 445 is reachable but access fails | For SMB over Local NetBIOS Resolution, the port check contacts the discovered IP without signing in. Check the separate sign-in and folder results for the named share. |

Use **Copy report** or **Export report** to share results with support. Review host names, addresses, paths, and errors before sending the report.

## Update or remove the app

- **Update in the app.** Choose **About → Update**. The app verifies the MSI before launching Windows Installer. Stable installations offer stable updates only. Prerelease installations also offer newer prereleases.
- **Update manually.** Close **Admin settings**, right-click the tray icon, and choose **Quit** before running the new MSI. To verify the download in PowerShell, run `Get-FileHash .\installer.msi -Algorithm SHA256` with the actual file name and compare the result with the release's `.msi.sha256` file.
- **Repair or uninstall.** Quit the app and rerun the same MSI. **Uninstall** removes the app, service, startup registration, and managed name entries. Machine settings, user files, Windows credentials, and mapped drives remain.

### Where settings are stored

The app and service share `%ProgramData%\ClutchFrontier\WindowsCredSync\settings.json`. The service coordinates selection across sessions, preserves manual LMHOSTS entries, and reports conflicts.

Each user's saved credentials and skipped prompts live in `%APPDATA%\ClutchFrontier\WindowsCredSync\credentials.dat`. Passwords use [current-user DPAPI](https://learn.microsoft.com/dotnet/api/system.security.cryptography.protecteddata). Keep access to the original Windows profile.
