# Reproduce the custody trail for a raw download

Use an authorized lab record. Copy its evidence ID, open Custody, clear the local filter and record the latest sequence. Request Original bytes, then reload the trail for the same evidence ID.

| Action | Check |
| --- | --- |
| EVIDENCE_VIEW | Match the actor and evidence target to the details request. |
| RAW_ACCESS | Confirm the raw bytes request. Check the saved file separately. |
| CUSTODY_VIEW | Reload again if the most recent view is absent from its own response. |

Filter by actor, sequence, reason or outcome. A case target may omit actions recorded against the evidence ID. Sequence gaps can represent other targets. System descriptions explain the request while analyst justifications describe intent. Historical rows without reasons stay unchanged.
