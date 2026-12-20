# Check collector availability and delivery

1. Open Overview and note **Live endpoints online**. Three live endpoints with three file imports should show 3 / 3 when all three are online.
2. Compare with Collectors. Imports have no heartbeat and revoked identities no longer count toward the live total. A missing or invalid heartbeat leaves a live endpoint offline. A valid heartbeat must be less than 90 seconds old.
3. Check two readings of the same endpoint. If the timestamp advances but the source is quiet, generate one authorized test event on that endpoint and check its receipt in Evidence explorer.
4. Record the source type, receipt timestamp, evidence ID and queue counts. Check case access before treating an empty receipt list as a collection failure.

## Queue triage

Queued records still await delivery. Awaiting seal means final confirmation is outstanding. For blocked or quarantined records, inspect the local error and preserve the spool. Missing queue data is unknown. If stored bytes approach the configured cap, check delivery and available space before adding test traffic. Physical allocation can differ from stored data.
