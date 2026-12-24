# Laptop validation and performance audit

This audit covers the Windows laptop build on the `codex/laptop-performance-audit` branch.
The reference tree is `8c35e31`. The laptop and the default GitHub branch have different
feature sets. Review integration separately before releasing to other installations.

## Validation results

| Check | Result | Scope |
| --- | --- | --- |
| Python application | 195 passed | Intake, isolation, verification, export, detection, agent and recovery tests |
| Web application | 26 passed | Polling, cancellation, errors and presentation |
| Standalone lab | 9 passed | Local simulation tests |
| TypeScript and production bundle | Passed | The local HTTP check loaded both compiled assets |
| Local HTTP acceptance | Passed | Eleven authenticated routes, signed export verification and offline recovery |
| Restored fixture | Passed | Six records matched, signing identity and custody head matched, archive verification valid |
| Python package dependencies | Passed | pip check reported no broken requirements |
| Compose configuration | Passed | Default, virtual, cloud, lab and demo site using temporary configuration values |
| Windows scripts | Passed | Parsed scripts, native System and Application channel tests, isolated 4625 feed simulations |

The test client emitted one Starlette warning about its deprecated HTTPX compatibility path.
Review the test dependency migration when refreshing the lock file. The checks above
did not exercise a deployed PostgreSQL cluster, an independent witness, a live Kali
endpoint, or a new cloud upload. The recovery exercise used a separate directory on
the same computer.

## Analysis performance

The benchmark ran three batches of 100 sealed synthetic records for each worker path,
alternating the order. The median elapsed time fell from 0.8073 seconds to 0.1873
seconds per batch, a 4.31-fold improvement in this workload. The single-job path used
300 write transactions per batch. The grouped worker used four on this machine.
All 600 records verified after processing. The measurement excludes collection,
network transport, sealing, and rendering. The laptop workload can change these numbers.

Workers process at most 25 database-only jobs per transaction and check a 100 ms
budget between jobs. A savepoint isolates a failed detector from the other results.
Original archive writes retain the existing file flush and sync behavior.
The background queue requests summaries and loads request and result data when
an operator opens one job.

## Model checks

Two runs on the pinned Loghub Linux archive read 25,567 records and used
168 routine five-minute windows for the baseline. Of 993 later evaluation windows,
169 were flagged. Saved model bytes and predictions matched between runs.
Predictions were checked again after reloading the saved file.
The corpus is unlabeled. These counts establish reproducibility and cannot establish
attack recall, precision or an attack count.

View the local report under **Models & rules → Lab results**. The lab model stays
separate from operational alerts. For a live baseline, review an interval with at
least 30 occupied five-minute asset windows and variation in the training features.
The chronological split needs at least 20 training windows and five later holdout
windows. Scoring starts in a new interval after the baseline.

## Reproduce the checks

Run from the repository root with the locked Python environment and web dependencies
installed. Use an isolated terminal with no deployment variables configured.
The benchmark and HTTP smoke check create temporary synthetic stores.
The training command uses the local pinned archive or downloads it when absent.

~~~powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m unittest discover -s lab/tests
pnpm --dir web test
pnpm --dir web build
.\.venv\Scripts\python.exe -m scripts.audit_smoke
.\.venv\Scripts\python.exe -m scripts.benchmark_analysis
.\.venv\Scripts\python.exe -m scripts.train_loghub --repeat 2
~~~

## Operator checks

- The Windows feed installer supports an incremental cursor. Existing protected
  scheduled tasks keep their installed reader until an administrator applies
  the [feed upgrade](WINDOWS-LOGIN-FEED.md).
- At the next normal server startup, inspect **Background jobs**. Interrupted
  transfers use the existing retry budget. The scheduler checks for active jobs
  and waits for the configured interval after the last completed or failed run.
- A tracked remote object found after interruption must pass a readback digest
  check and retain the same remote identity before registration. Conflicting
  nodes and mismatched bytes require investigation. Historical failed jobs are
  retained. Keep expiry guards in place for copies that lack local evidence.
- Confirm fresh collector heartbeats and verify a newly sealed event before
  treating the deployment as ready for a live demonstration.
