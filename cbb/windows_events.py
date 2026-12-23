"""Bounded Windows Event Log reads without spawning a console."""
import ctypes as ct
from ctypes import wintypes as w
from contextlib import contextmanager
from xml.etree import ElementTree as ET


def read_channel(channel, record):
    if not channel or "\0" in channel or record < 0:
        raise ValueError("Invalid event log query")
    api = ct.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)
    handle = w.HANDLE
    number = w.DWORD
    ref = ct.POINTER(number)
    api.EvtQuery.argtypes = [handle, w.LPCWSTR, w.LPCWSTR, number]
    api.EvtQuery.restype = handle
    api.EvtNext.argtypes = [handle, number, ct.POINTER(handle), number, number, ref]
    api.EvtRender.argtypes = [handle, handle, number, number, w.LPVOID, ref, ref]
    api.EvtClose.argtypes = [handle]

    @contextmanager
    def opened(h):
        if not h:
            raise ct.WinError(ct.get_last_error())
        try:
            yield h
        finally:
            api.EvtClose(h)

    def fetch(after, limit):
        xpath = f"*[System[EventRecordID > {after}]]" if after else "*"
        # Channel path plus forward for incremental reads, reverse for baseline.
        flags = 1 | (0x100 if after else 0x200)
        events = []
        total = 0
        with opened(api.EvtQuery(None, channel, xpath, flags)) as query:
            for _ in range(limit):
                event, count = handle(), number()
                if not api.EvtNext(query, 1, ct.byref(event), 3000, 0, ct.byref(count)):
                    error = ct.get_last_error()
                    if error == 259:  # ERROR_NO_MORE_ITEMS
                        break
                    raise ct.WinError(error)
                with opened(event):
                    size, props = number(), number()
                    api.EvtRender(None, event, 1, 0, None, ct.byref(size), ct.byref(props))
                    error = ct.get_last_error()
                    if error != 122:
                        raise ct.WinError(error)
                    total += size.value
                    if total > 20 * 1024 * 1024:
                        raise ValueError("Windows event query exceeded its bounded response")
                    buf = ct.create_unicode_buffer(size.value // ct.sizeof(ct.c_wchar))
                    if not api.EvtRender(None, event, 1, size.value, buf, ct.byref(size), ct.byref(props)):
                        raise ct.WinError(ct.get_last_error())
                    xml = buf.value
                    rid = int(ET.fromstring(xml).findtext("{*}System/{*}EventRecordID"))
                    events.append({"record_id": str(rid), "xml": xml})
        return events if after else events[::-1]

    reset = None
    if record:
        newest = fetch(0, 1)
        if not newest or int(newest[0]["record_id"]) == record:
            return {"reset_from": None, "events": []}
        if int(newest[0]["record_id"]) < record:
            reset, record = str(record), 0
    events = fetch(record, 100)
    if sum(len(e["xml"].encode()) for e in events) > 10 * 1024 * 1024:
        raise ValueError("Windows event query exceeded its bounded response")
    return {"reset_from": reset, "events": events}
