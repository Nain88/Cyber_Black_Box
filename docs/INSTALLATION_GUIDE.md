# Installation and recovery

Use Windows 11, Python 3.12 x64 with the py launcher, Git, Node 22 and pnpm 10.20 or a compatible version. The laptop used Python 3.12.10, Node 22.23.5 and pnpm 11.25.0. Docker Desktop with WSL 2, VMware, OpenSSH, Suricata with Npcap, Zeek, Ollama and MEGAcmd support optional features.

1. Extract the source package into a writable directory. Keep sensitive live data outside synced folders. Run Setup-Cyber-Black-Box.cmd. It installs requirements.lock and web/pnpm-lock.yaml and builds the interface. Setup needs network access. The prebuilt UI is included.
2. Start-Cyber-Black-Box.cmd starts the Windows API and workers. Complete initial administrator setup with the locally displayed token on a fresh install. Keep the signing key protected. Existing installations use their existing accounts.
3. Run Start-Docker.cmd once on a fresh Docker deployment to generate local secrets and build the image. Create a separate Docker administrator via the setup screen. Use the generated .env, never deploy blank values from .env.example. The Windows UI can open a second local deployment by setting the following line in web/.env.production.local before rebuilding with pnpm --dir web build. Quotes preserve the fragment.

    VITE_CBB_LAB_PAGE_URL="http://localhost:8766/#lab"

4. For a new Windows laptop use Setup-Windows-Collector.cmd after administrator setup with the server stopped. Confirm the interface in Tools & sensors. Use Collectors to issue a unique short-lived enrollment per additional host. Verify the server public key independently. See AGENT_GUIDE.md for the supported agent commands. Never share an identity between laptops.
5. For Kali, install a private Python environment with the project dependencies, log into the guest user session and configure the private VM address, port and user in work/kali-connection.json. Place the restricted operator key and independently verified host record in work/kali-ssh and work/kali-known-hosts. Start-Kali-Bridge.cmd forwards guest 127.0.0.1 port 18767 to the Windows API. The agent must use that address. Enable journal collection with a narrow watch directory and match its signed policy in Collectors. This laptop uses cloudbox-journal.service under the guest user and ~/cloudbox-collector/state. Check with systemctl --user status cloudbox-journal.
6. Run Check-Project-Health.cmd. Confirm heartbeats and newly sealed records. Start-Windows-Collector.cmd can resume the local agent. Start-Docker-Lab.cmd starts an already configured stack. Restart-Cyber-Black-Box.cmd performs a managed stop and start.

## Offline model

Run .venv\Scripts\python.exe -m scripts.train_loghub --repeat 2 from the root. The script fetches the public archive and verifies a pinned SHA-256 before use. Inspect output/loghub-linux/training-report.json. No live evidence is used.

## Backup and migration

Stop-Cyber-Black-Box.cmd stops local collection, the managed bridge and the project Compose services. Use unique destinations outside live data. Protect backups with the same restrictions as the originals.

    .venv\Scripts\python.exe -m cbb.cli --data data backup D:\CBB-Private\new-backup
    .venv\Scripts\python.exe -m cbb.cli --data D:\CBB-Private\new-restore restore D:\CBB-Private\new-backup
    .venv\Scripts\python.exe -m cbb.cli --data D:\CBB-Private\new-restore verify

Restore into an empty folder, compare the independently retained public key and checkpoint, then test on an isolated port. Keep the original intact until acceptance. Review schema changes on a restored copy before any upgrade. No automatic cross-engine migration was performed. Docker also needs a coordinated database dump, evidence volume, trust volume and private environment backup. Preserve enrollment state and pending queues only for the same endpoint. Re-enroll replacement endpoints.
