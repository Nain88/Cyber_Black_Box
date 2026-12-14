# Cyber Black Box • Laptop deployment • 14 December 2026

**Ready for a supervised rehearsal.** Use Start-Cyber-Black-Box.cmd and wait for Check-Project-Health.cmd. A complete two-hour presentation remains unverified.

The authoritative checkout is on drive D in CloudBox at Git revision 6c546dc with local changes. The Downloads release is an older migration source. No tracked files were missing. Existing launcher changes were retained. The protected backup folder on D is CloudBox-Backup-20261214-214101. It holds source and configuration snapshots, SQLite backups, copied archive files and a PostgreSQL logical dump. It is private and excluded from distribution. The logical dump alone cannot restore the Docker signing and evidence volumes.

| Component | Finding and action | Result and evidence |
|---|---|---|
| Windows API | Reused the existing SQLite identity, added a managed shutdown signal | PASS. Readiness, fresh and repeated startup, clean stop |
| Dashboard | Corrected fragment parsing, lab navigation and PKT filters | PASS for navigation. Edge opened 19 views and a separate Docker tab |
| Windows agent | Enabled allowed and blocked firewall logging and restored read permissions after rotation. Moved the test watch outside agent storage | PASS for System/Application configuration, live Windows event, FIM and firewall evidence. Security channel unverified |
| Kali | User service failed on system HTTP libraries. Installed compatible local dependencies, enrolled a dedicated identity and recovered the SSH bridge on guest loopback 18767 | PASS. Journal and FIM markers, heartbeat, drained queue |
| Docker | Resolved port collision. Rebuilt application image and checked persistent services | PARTIAL. Four healthy containers and six isolated synthetic records. Operator setup pending |
| Network | Added Npcap lookup, sharing-violation retries and a 125-minute bounded session | PASS for EVE delivery. Full duration and every alert type unverified |
| Storage | Compared actual records with SHA-256 and verified the backup locally | PASS for 22,326 records. Independent witness pending |
| ML | Recovered the original research script and shared the window/fit functions | PASS offline. The two runs matched. No live activation |
| WSL | Docker Desktop is the only installed distribution | PARTIAL. Docker runs. No independent journal source |
| Cloud | Local mock restore tests passed | BLOCKED for live transfer. No private data uploaded |

See TEST_RESULTS.md, PERFORMANCE_REPORT.md and REMAINING_REQUIREMENTS.md for scope. The application uses HTTP polling. A WebSocket server is not required.
