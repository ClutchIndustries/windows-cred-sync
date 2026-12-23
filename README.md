# Clutch Cred Sync

**Keep the same drive letters and server names at the office and on the go.**

Your team opens project files on `S:` at the office. At home, the same server might have a different address over the VPN. Clutch Cred Sync reconnects the drive on Windows 11 so everyone can keep using the same shortcuts, file paths, and saved sign-ins.

**[Download for Windows 11 x64](https://github.com/ClutchIndustries/windows-cred-sync/releases)** · [Installation and usage](INSTALL.md) · [Troubleshooting](INSTALL.md#troubleshooting)

<img src="docs/images/status.png" width="772" alt="Clutch Cred Sync showing FILES01 ready over Wi-Fi with the Projects share connected as drive S">

*The Status tab shows which connection Windows is using and which drives are ready. The illustrations use example server details.*

## Configure once for everyone on the computer

Administrators choose how to reach each server and which shares to map. Each person saves one sign-in per server in their own Windows account and can use it for shared folders, Remote Desktop, and other applications.

## Move between networks

Clutch Cred Sync checks connections when a laptop wakes up or changes networks. It can find a server on the local network, use Cloudflare WARP or WireGuard, or connect to a known IP address. Keep the current connection while it works, or switch back to a preferred connection as soon as it becomes available.

## See why a drive is offline

The built-in connection test checks the network path, SMB sign-in, and folder access separately. Users can share a diagnostic report with IT without changing their drive mappings.

[Set up your first shared drive](INSTALL.md#configure-a-server) · [Contact support](mailto:support@clutchfrontier.com) · [Build from source](BUILD.md)
