# Cyber Black Box Endpoint for Windows

This is a per-user collector for approved Windows PCs. Analysis, evidence sealing, case access and alerts remain on the main Windows dashboard. No Docker, Kali or separate Python install is required on the client.

## Main PC

1. Run Start-Cyber-Black-Box.cmd and finish administrator setup at http://127.0.0.1:8765.
2. Run Start-LAN-Receiver.cmd. Choose the number for the approved private Ethernet or Wi-Fi adapter. Check the printed subnet. Keep the receiver window open. Press Ctrl+C to stop it.
3. Distribute the ZIP and **only connection.json** from the displayed receiver directory using a trusted channel. Never distribute server.key, the receiver directory, identity.bin or the queue. Verify package and profile hashes independently with your administrator. This local build is unsigned. The included checksum helps detect accidental file damage.
4. In Collectors choose Enroll collector. Create a Windows code for one PC at a time. Send each code privately and separately. Codes expire after ten minutes and work once. The receiver shares the server's enrollment rate limit. Keep attempts below ten per minute.

The receiver uses HTTPS on TCP 9443, accepts only the selected IPv4 subnet and exposes collector routes only. Keep 8765 local. If connectivity fails, ask IT to check the private network policy for 9443 from approved PCs only. Do not disable the firewall. Use a stable private address. The receiver stores its TLS key in the main Windows user's local application data. Restrict access and plan certificate replacement and re-enrollment before the one-year expiry or an address change. This version targets the local Windows deployment without mandatory client certificates.

## Approved PC

1. Extract the ZIP. Double-click Install-Endpoint.cmd as the intended Windows user. Open Cyber Black Box Endpoint from Start. Alternatively run CyberBlackBox-Endpoint.exe directly.
2. Browse to connection.json. Enter the one-time code and a helpful tag, for example Finance-01. Choose only sources you have permission to send. Check the authorization box and click Review and enroll. Compare the server address and signing key with the main PC before confirming.
3. Click Start collection. Keep the app open. After sign-in or reboot, reopen it and press Start collection again. Stop collection or close the window to pause.
4. On the main PC, check Collectors for the hostname, label and heartbeat. Compare both UUIDs with the client. Use View evidence with an investigator account to check for new records. Other roles, including admin, see only assigned case evidence. Opening an event shows both IDs plus current registry and heartbeat information. Names are self-reported and can repeat. The IDs identify the enrollment, not a hardware attestation.

## Scope and recovery

- Windows events start with up to 100 recent entries per channel. System is the default. Add Application under Configure if authorized. Only these two channels are supported here. A local System event may have no network destination.
- Optional Windows firewall, Suricata EVE and Zeek JSON inputs must already exist and be readable. They may include historical lines. For file integrity checks select a dedicated local folder and approve the same path in Collectors > Configure. File checks can consume CPU on large folders.
- The app keeps credentials protected with Windows DPAPI under %LOCALAPPDATA%\CyberBlackBox\EndpointData. Pending evidence uses a local SQLite queue with a 128 MiB budget. The queue is not encrypted by the app. Use protected accounts and encrypted disks. Check queued, blocked and quarantined counts. Long outages, full storage and source rotation can cause gaps.
- Revoke missing PCs from Collectors. The endpoint stops on an authorization rejection. An offline endpoint cannot receive revocation until it reconnects. Avoid copying an enrolled install or changing its Windows user or hostname. For re-enrollment, first reconcile outstanding records with the administrator, revoke the old ID and secure the old data directory before starting fresh.
- To uninstall, close the app, revoke its ID and remove the Start menu shortcut and %LOCALAPPDATA%\CyberBlackBox\Endpoint program folder. Retain EndpointData under your organization's evidence policy. No service or automatic startup entry is installed.
