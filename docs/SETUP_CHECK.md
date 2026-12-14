# Check a Cyber Black Box deployment

Run **Check-Setup-Report.cmd** in the Windows checkout before a demonstration.
It prints a summary and saves HTML and JSON snapshots under `work/diagnostics`.
Open the most recent HTML file offline. Print it from the browser if you need a paper checklist.
The UTC timestamp inside each report identifies the observation.

This check does not run setup, start a service, sign in, enroll an agent or repair evidence.
You can run it while the collectors are working.
It uses the existing Python environment and the standard library.

## Command line

From the checkout root in PowerShell, run one of the following.

```powershell
.\.venv\Scripts\python.exe scripts\check_setup.py
.\.venv\Scripts\python.exe scripts\check_setup.py --windows-only
.\.venv\Scripts\python.exe scripts\check_setup.py --save --html
.\.venv\Scripts\python.exe scripts\check_setup.py --json
```

| Option | Effect |
| --- | --- |
| No flags | Print findings without saving a report |
| --windows-only | Skip the Docker endpoint and port checks |
| --json | Emit one JSON document on standard output |
| --save | Create a dated JSON file |
| --html | Create a printable, self-contained HTML file |

Combine flags as needed. Saved file notices use standard error so JSON remains parseable.
An existing filename is never overwritten.

## Interpreting a result

| Exit code | Meaning |
| --- | --- |
| 0 | No warnings or failures in the selected checks |
| 1 | At least one warning requires review |
| 2 | A check failed, the command was invalid or a requested report could not be saved |

An INFO entry describes activity such as pending acknowledgments.
Compare successive samples before treating an active queue as a backlog.
A warning about administrator setup means the dashboard responded but still needs enrollment of its first administrator.

## Dashboard and database identity

The Windows dashboard uses IPv4 loopback port 8765.
The Docker check reads a single decimal CBB_PORT assignment from the checkout's .env file.
Use a distinct port for Docker. The normal local configuration uses 8766.
The checker skips ambiguous assignments and never evaluates shell expressions.
It contacts only the readiness and status endpoints and does not follow redirects.

Compare the Windows dashboard identity against the local SQLite deployment.
If they differ, identify which checkout owns the port before sending any data.
A successful Docker separation check means the two dashboards reported different IDs.
Verify individual container health with `docker compose ps` when troubleshooting dependencies.

## Collector and capture checks

The report samples up to 100 active collectors in database ID order.
Numbers can change when enrollment changes. Inspect the authenticated Collectors page for names.
A heartbeat at least 90 seconds old triggers a warning.
A missing, future or stale heartbeat suppresses the associated historical queue readings.
After a laptop resumes, check the VM and the SSH bridge if the Linux heartbeat stays stale.
If firewall inputs are unreadable after rotation, review the current file's read permission.

A running capture needs a status update less than 30 seconds old.
Confirm that the expected adapter is active and look for fresh events in Evidence explorer.
A readable input can be idle. Check the original occurrence and receipt times separately.

## Processing and storage

Review pending analysis or staged receipts once the oldest item reaches 120 seconds.
Look at the worker logs and free space before changing retry settings.
Historical failed jobs may have successful retries. Inspect their individual outcomes.
Preserve the spool, cursor, signing identity and original evidence during recovery.

The local volume warning starts below 5 GiB free. Below 1 GiB is a failure.
Queue usage reaches warning level at 80 percent and failure at full capacity.
These thresholds are practical review points. Measure actual growth before a long capture.

## Privacy and scope

The report omits collector names, file paths, deployment IDs, keys and raw error messages.
It includes operational details such as timestamps, port numbers and queue counts.
Review it before sharing. Keep generated reports out of source control.

The checker reads a local SQLite snapshot and does not query the Docker database directly.
Use signed evidence verification for integrity checks and separately confirm witness status.
A successful snapshot cannot establish uninterrupted collection over a two-hour rehearsal.
