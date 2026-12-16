"""Cyber Black Box Endpoint for Windows. Run in the foreground as a normal user."""

import json
import os
import queue
import socket
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import win32api
import win32event
import win32crypt
import win32evtlog

from cbb.endpoint import Endpoint, enroll, load_identity, parse_profile, read_events

ROOT = Path(os.environ["LOCALAPPDATA"]) / "CyberBlackBox" / "EndpointData"
TITLE = "Cyber Black Box Endpoint"


class App:
    def __init__(self, window):
        self.window = window
        window.title(TITLE)
        window.configure(background="#11283e")
        window.protocol("WM_DELETE_WINDOW", self.close)
        window.resizable(True, True)
        self.stop = threading.Event()
        self.messages = queue.Queue()
        self.running = False
        self.closing = False
        self.info = tk.StringVar(value="Ready")
        self.stats = tk.StringVar()
        self.inputs = {}
        tk.Label(
            window,
            text="CYBER BLACK BOX    /    ENDPOINT",
            bg="#11283e",
            fg="#72e0ce",
            font=("Segoe UI", 12, "bold"),
            anchor="w",
            padx=22,
            pady=15,
        ).pack(fill="x")
        self.panel = ttk.Frame(window, padding=(22, 14))
        self.panel.pack(fill="both", expand=True)
        self.panel.columnconfigure(1, weight=1)
        tk.Label(
            window,
            textvariable=self.info,
            bg="#11283e",
            fg="white",
            wraplength=540,
            justify="left",
            anchor="w",
            padx=22,
            pady=12,
        ).pack(fill="x")
        self.cfg = load_identity(ROOT) if (ROOT / "identity.bin").exists() else None
        if self.cfg:
            self.overview()
        else:
            self.setup()
        window.after(200, self.receive)

    def text(self, row, value, heading=False):
        ttk.Label(
            self.panel,
            text=value,
            wraplength=510,
            justify="left",
            font=("Segoe UI", 12 if heading else 10, "bold" if heading else "normal"),
        ).grid(row=row, column=0, columnspan=3, sticky="w", pady=5)

    def field(self, row, key, label, default="", browse=False):
        v = self.inputs[key] = tk.StringVar(value=default)
        ttk.Label(self.panel, text=label).grid(
            row=row, column=0, sticky="w", pady=4, padx=(0, 9)
        )
        ttk.Entry(
            self.panel, textvariable=v, width=42, show="*" if key == "token" else ""
        ).grid(row=row, column=1, columnspan=1 if browse else 2, sticky="ew", pady=4)
        if browse:

            def choose():
                pick = (
                    filedialog.askdirectory
                    if key == "allowed_paths"
                    else filedialog.askopenfilename
                )
                result = pick(parent=self.window)
                if result:
                    v.set(result)

            ttk.Button(self.panel, text="Browse", command=choose).grid(
                row=row, column=2, padx=(6, 0)
            )

    def setup(self):
        self.text(0, "Connect this computer", True)
        self.text(
            1,
            "Use a connection profile from your administrator. The computer name, assigned label, OS, source status and selected records will be sent to that server.",
        )
        self.field(2, "profile", "Connection profile", browse=True)
        self.field(3, "token", "One-time code")
        self.field(4, "label", "Department / tag", socket.gethostname())
        self.text(5, "Approved sources", True)
        self.events = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            self.panel,
            variable=self.events,
            text="Windows System / Application events allowed by the server",
        ).grid(row=6, column=0, columnspan=3, sticky="w")
        self.text(
            7,
            "Optional inputs. Leave unapproved sources blank. File monitoring also needs a matching server policy.",
        )
        for i, (k, label) in enumerate(
            [
                ("allowed_paths", "Watched folder"),
                ("firewall_files", "Firewall log"),
                ("eve_files", "Suricata EVE"),
                ("zeek_files", "Zeek JSON log"),
            ],
            8,
        ):
            self.field(i, k, label, browse=True)
        self.consent = tk.BooleanVar()
        ttk.Checkbutton(
            self.panel,
            text="I have permission to enroll this computer and share these sources.",
            variable=self.consent,
        ).grid(row=12, column=0, columnspan=3, sticky="w", pady=8)
        self.button = ttk.Button(
            self.panel, text="Review and enroll", command=self.submit
        )
        self.button.grid(row=13, column=0, columnspan=3, sticky="ew", pady=5)

    def submit(self):
        if not self.consent.get():
            self.info.set("Authorization required before enrollment.")
            return
        values = {key: v.get().strip() for key, v in self.inputs.items()}
        try:
            file = Path(values.pop("profile"))
            if file.stat().st_size > 32768:
                raise ValueError()
            profile = parse_profile(json.loads(file.read_text(encoding="utf-8-sig")))
        except Exception:
            self.info.set("Choose a valid administrator-issued connection profile.")
            return
        code = values.pop("token")
        label = values.pop("label")
        values["events"] = self.events.get()
        if not code or not label or not any(values.values()):
            self.info.set("Enter a code, a label and at least one approved source.")
            return
        details = "\n".join(f"{k}: {v}" for k, v in values.items() if v)
        if not messagebox.askokcancel(
            TITLE,
            f"Verify this server with your administrator.\n\n{profile['server']}\nSigning key: {profile['public_key']}\n\n{socket.gethostname()} | {label[:40]}\n{details}\n\nWindows event collection starts with up to 100 recent records per approved channel. Selected log files may include earlier entries.",
        ):
            return
        self.inputs["token"].set("")
        self.button.state(["disabled"])
        self.running = True
        self.info.set("Verifying the server and enrolling…")

        def work():
            try:
                self.messages.put(
                    ("enrolled", enroll(ROOT, profile, code, label, values))
                )
            except Exception as exc:
                self.messages.put(("failed", type(exc).__name__))

        threading.Thread(target=work).start()

    def overview(self):
        for widget in self.panel.winfo_children():
            widget.destroy()
        cfg = self.cfg
        self.text(0, cfg["hostname"] + "  /  " + cfg["label"], True)
        self.text(1, cfg["server"])
        self.text(2, "Collector ID   " + cfg["collector_id"])
        self.text(3, "Asset ID         " + cfg["asset_id"])
        self.text(4, "Approved on this PC", True)
        selection = (
            ["System / Application events (signed channels only)"]
            if cfg["enable_events"]
            else []
        )
        for k in ("allowed_paths", "firewall_files", "eve_files", "zeek_files"):
            selection.extend(cfg[k])
        self.text(5, "\n".join(selection))
        self.text(
            6,
            "Closing this window stops collection. Unconfirmed records stay in the local queue.",
        )
        ttk.Label(self.panel, textvariable=self.stats, wraplength=505).grid(
            row=7, column=0, columnspan=3, pady=10, sticky="w"
        )
        self.button = ttk.Button(
            self.panel, text="Start collection", command=self.toggle
        )
        self.button.grid(row=8, column=0, columnspan=3, sticky="ew", pady=8)
        self.info.set("Enrolled · stopped")

    def toggle(self):
        if self.running:
            self.stop.set()
            self.info.set("Finishing the current cycle…")
            self.button.state(["disabled"])
            return
        self.stop.clear()
        self.running = True
        self.button.configure(text="Stop collection")
        self.info.set("Connecting…")
        threading.Thread(target=self.collect).start()

    def collect(self):
        agent = None
        try:
            agent = Endpoint(self.cfg, ROOT)
            n = 0
            while not self.stop.is_set():
                health = agent.cycle(reconcile=n % 12 == 0)
                if agent.denied:
                    raise PermissionError("Enrollment revoked")
                n += 1
                errors = sorted({k.split(":")[0] for k in health["errors"]})
                s = health["spool"]
                status = (
                    "Issues with " + ", ".join(errors)
                    if errors
                    else "Connected · last cycle " + time.strftime("%H:%M:%S")
                )
                if self.cfg["allowed_paths"] and not agent.current_roots():
                    status += " · waiting for folder policy"
                stats = f"Queued {s['queued']}    Awaiting seal {s['awaiting_seal']}    Blocked {s['blocked']}    Quarantined {s['quarantined']}"
                self.messages.put(("health", (status, stats)))
                self.stop.wait(
                    max(3, min(60, int(agent.configuration.get("poll_seconds", 5))))
                )
        except Exception as exc:
            self.messages.put(("failed", type(exc).__name__))
            return
        finally:
            if agent:
                agent.close()
        self.messages.put(("done", None))

    def receive(self):
        while not self.messages.empty():
            action, data = self.messages.get()
            if action == "health":
                self.info.set(data[0])
                self.stats.set(data[1])
                continue
            self.running = False
            self.button.state(["!disabled"])
            if action == "enrolled":
                self.cfg = data
                self.overview()
            elif action == "failed":
                self.info.set(
                    "Unable to continue ("
                    + data
                    + "). Check permissions, profile, server and enrollment code."
                )
            else:
                self.info.set("Stopped · queue retained")
            if self.cfg:
                self.button.configure(text="Start collection")
        if self.closing and not self.running:
            self.window.destroy()
        else:
            self.window.after(200, self.receive)

    def close(self):
        if self.running:
            self.closing = True
            self.stop.set()
            self.button.state(["disabled"])
            self.info.set("Finishing safely before closing…")
        else:
            self.window.destroy()


if __name__ == "__main__":
    mutex = win32event.CreateMutex(None, False, r"Local\CyberBlackBoxEndpoint")
    if win32api.GetLastError() == 183:
        messagebox.showinfo(TITLE, "Endpoint is already open in this session.")
    else:
        window = tk.Tk()
        try:
            App(window)
            window.mainloop()
        except Exception:
            messagebox.showerror(
                TITLE,
                "The protected local identity could not be opened. Use the original Windows account and contact your administrator.",
            )
            sys.exit(1)
