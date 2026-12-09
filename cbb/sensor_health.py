"""Local sensor liveness observations, not remote attestation."""
import json
from pathlib import Path
from datetime import datetime,timezone

def input_health(paths):
    result=[]
    for value in paths:
        path=Path(value);item={"path":str(path),"state":"MISSING"}
        try:
            with path.open("rb") as stream:
                stat=path.stat()
                stream.read(1)
            item.update(state="READABLE",bytes=stat.st_size,modified_at=datetime.fromtimestamp(stat.st_mtime,timezone.utc).isoformat())
        except FileNotFoundError:item["state"]="MISSING"
        except OSError:item["state"]="UNREADABLE"
        status=path.parent/"sensor-status.json"
        try:
            with status.open(encoding="utf-8") as stream:
                payload=stream.read(32769)
            if len(payload)>32768:raise ValueError("Sensor status exceeds the size limit")
            sensor=json.loads(payload)
            age=(datetime.now(timezone.utc)-datetime.fromisoformat(sensor["updated_at"])).total_seconds()
            item["sensor"]={**sensor,"status_age_seconds":round(age),"fresh":0<=age<30}
        except FileNotFoundError:
            pass
        except (OSError,ValueError,KeyError,TypeError,OverflowError):
            item["sensor"]={"state":"STATUS_UNAVAILABLE","fresh":False}
        result.append(item)
    return result
