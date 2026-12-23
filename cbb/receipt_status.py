"""Read-only receipt lookups scoped to the authenticated collector."""
from typing import Annotated

from fastapi import Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select

from . import db as D

RECEIPT_BATCH_LIMIT = 256
ReceiptID = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")]


class ReceiptBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ids: list[ReceiptID] = Field(min_length=1, max_length=RECEIPT_BATCH_LIMIT)

    @field_validator("ids")
    @classmethod
    def unique_ids(cls, ids):
        if len(set(ids)) != len(ids):
            raise ValueError("Each receipt ID must be unique")
        return ids


def register_receipt_status(app, service, collector, rate):
    @app.post("/api/v1/receipts/status")
    def receipt_status(body: ReceiptBatch, col=Depends(collector)):
        rate("receipt-status:" + col["id"], 120)
        r = D.receipts.c
        query = select(r.id, r.state, r.evidence_id, r.error).where(
            r.collector_id == col["id"], r.id.in_(body.ids)
        )
        with service.db.read() as c:
            found = {item["id"]: dict(item) for item in c.execute(query).mappings()}
        # Absent and other collectors' receipts yield exactly the same result.
        # An explicit marker distinguishes absence from a truncated response.
        return {"items": [found.get(rid, {"id": rid, "state": "MISSING"}) for rid in body.ids]}
