# Read verification progress and assurance

Start a verification from Integrity and save the job ID. Match the ID in Background jobs before comparing progress. A visible jobs page polls every two seconds. It lists the latest 100 permitted operations excluding per-event analysis.

The worker counts checkpoints, evidence rows, custody entries, closed segments and artifacts in one read snapshot. Each counts as one unit even if the file is large. Progress is throttled and may stay flat during a long check. The worker reserves 100 percent for completion.

| Observation | Operator response |
| --- | --- |
| RUNNING | Check the last update and worker health. Avoid queuing duplicates. |
| COMPLETE | Inspect the verdict, checked count, unavailable items and failures. |
| INVALID | Preserve the findings and investigate affected IDs. |
| UNANCHORED | Record the missing assurance and review the checkpoint setup. |
| LOCAL_CHECK_ONLY | Report local consistency only. Independent trust needs separate evidence. |

A downloaded copy test covers the selected bytes. Archive verification covers the snapshot. Neither proves that every endpoint delivered every event.
