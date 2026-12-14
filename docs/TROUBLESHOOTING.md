# Troubleshooting

| Symptom | Check and recovery |
|---|---|
| Dashboard unreachable | Run Check-Project-Health.cmd and inspect work/backend.err. Confirm the correct checkout owns 8765. Reopen Start-Cyber-Black-Box.cmd after a clean stop. |
| Lab opens the wrong deployment | Reload the Windows page with Ctrl+F5. Check the quoted Vite URL in INSTALLATION_GUIDE.md, then rebuild. Docker needs its own administrator. |
| Docker starting slowly | Run docker compose ps from the root. Wait for healthy services and check localhost:8766/health/ready. Keep the existing volumes and local environment. |
| Kali stale | Check VMware, guest login, current private address, pinned host key and work/kali.err. In the guest run curl --max-time 5 http://127.0.0.1:18767/health/ready and systemctl --user status cloudbox-journal. Start-Kali-Bridge.cmd retries the connection on demand. Preserve the spool and cursor. |
| Firewall read error after rotation | Confirm logging is enabled. With operator approval run scripts/grant-firewall-read.ps1 from an administrator PowerShell under the collector owner. Check the latest event after log rotation. |
| Suricata stopped | Inspect sensor-data/sensor-status.json. Check the selected adapter, remaining disk budget and Npcap service. A normal timed session ends after 7,500 seconds. Reopening Start checks for a missing sensor. Keep EVE files intact. |
| File monitoring silent | Check the matching endpoint and central allowlists. The agent excludes its own state directory. Use watch under the checkout and ~/cbb-watch in Kali. |
| Queues grow | Compare heartbeat age, queued and awaiting-seal counts, disk space and Background jobs. Check the deployment identity before reconnecting. Keep pending events intact. |
| Verification fails | Preserve originals and logs. Verify a separate restore against a previously trusted key and checkpoint. Do not replace signing keys to cure an error. |

A receipt precedes final sealing. A heartbeat alone demonstrates connectivity. For every source, confirm a recent matching observation.
