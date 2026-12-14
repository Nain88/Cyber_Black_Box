# Performance measurements • 14 December 2026

Two disposable loopback servers used the pre-change source backup and current checkout. Each performed 25 sequential rounds of overview, single JSONL import, exact marker search and live-feed read. Every marker was returned in both read paths. Times in milliseconds use p50 / p95 / maximum. Startup is one sample per build. CPU is sampled per busy round across logical processors. Working set sums the test process tree.

| Measurement | Before | After |
|---|---:|---:|
| Startup, seconds | 3.00 | 2.37 |
| Overview | 11.95 / 22.88 / 32.32 | 13.19 / 22.76 / 31.59 |
| Synthetic import through preservation | 40.54 / 65.13 / 75.67 | 38.61 / 66.92 / 71.94 |
| Search | 13.67 / 20.25 / 25.90 | 12.97 / 19.53 / 23.43 |
| Live feed API | 14.80 / 23.29 / 23.70 | 13.98 / 22.52 / 29.04 |
| CPU percentage | 6.96 / 10.04 / 10.06 | 7.49 / 11.07 / 11.25 |
| Working set MiB | 83.56 / 83.73 / 83.74 | 83.19 / 83.45 / 83.46 |
| Initial Edge navigation visible, one sample | 638 | 871 |
| Live refresh interval, configured | 5,000 | 1,500 |
| Scheduled receipt requests for 50 pending IDs on a compatible server | 50 individual reads | 1 batch, individual fallback for missing results |

Startup and search improved in this sample. Import p95 and CPU rose slightly. Browser tests overlapped other workloads. These short runs cannot establish a persistent speedup. Live polling intervals exclude API and render time. The observed Windows marker took 2.435 s to reach the server. Kali took 44.017 s during first startup and backlog recovery, exceeding the five-second objective. Browser visibility latency for a live marker and equivalent pre-change endpoint delivery times remain unmeasured.

## Sustained local workload

Two readers paused 0.5 s between reads, with ten synthetic imports every ten seconds. The initial 60 s run recorded 229 reads with p50 / p95 / max of 15 / 32 / 484 ms. The 180 s run made 943 HTTP requests, including 685 timed reads at 16 / 47 / 406 ms. All 180 imported records sealed, four exports verified, no reader errors occurred and restart integrity passed. Sampled server RSS at 0, 60 and 120 s was 112.3, 114.5 and 122.8 MiB. The final 65 s regression run made 364 requests with 70 sealed records, three verified exports, zero reader errors and read p95 of 32 ms. Queues drained in all three runs. No timed queue-drain benchmark was recorded.

A separate 60 s live process sample recorded a mean 4.08% CPU, 132.09 MiB RSS, 0–77 staged receipts and 67.74 GiB free on D. This included concurrent tests. A two-hour stability guarantee would require a longer trial. Run the following with the project Python interpreter for a scheduled rehearsal.

    .venv\Scripts\python.exe scripts\evidence_soak.py --seconds 7200 --readers 2 --output work\two-hour-result.json

Use an unused output filename. The script creates disposable fixtures and checks integrity after restart.
