import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, it, expect } from "vitest";
import { FleetPanel } from "./FleetPanel";
import type { Row } from "./lib";
import {
  count,
  inspectFleet,
  initialFilter,
  aggregate,
  selectDevices,
  compareFleet,
  summaryReport,
  type Filter,
} from "./fleet";

const stamp = "2026-12-24T10:00:00Z";
const MiB = 1024 ** 2;
function agent(id = "A", overrides: Row = {}): Row {
  return {
    id,
    asset_id: "asset-" + id,
    name: "PC " + id,
    state: "ACTIVE",
    online: true,
    last_heartbeat: stamp,
    config_version: 2,
    health: {
      config_version: 2,
      disk_free: 2048 * MiB,
      errors: {},
      platform: "win32",
      endpoint: { os: "Windows 11", hostname: "local-only" },
      spool: {
        queued: 0,
        awaiting_seal: 0,
        blocked: 0,
        quarantined: 0,
        bytes: 0,
        max_bytes: 100,
      },
    },
    ...overrides,
  };
}
function health(values: Row, id = "A"): Row {
  const row = agent(id);
  return { ...row, health: { ...row.health, ...values } };
}
function queue(values: Row, id = "A") {
  return health({ spool: { ...agent().health.spool, ...values } }, id);
}
function inspect(...rows: unknown[]) {
  return inspectFleet(rows, stamp);
}
function device(row: Row) {
  return inspect(row).devices[0];
}
function codes(row: Row) {
  return device(row).findings.map((issue) => issue.code);
}
function panel(rows: Row[], stale = false) {
  return renderToStaticMarkup(
    <FleetPanel rows={rows} stamp={stamp} stale={stale} />,
  );
}

describe("Registry scope", () => {
  it("ignores revoked collectors, import markers and inactive records", () => {
    const fleet = inspect(
      agent(),
      agent("B", { state: "REVOKED" }),
      agent("C", { offline_import: true }),
      health({ kind: "offline-import" }, "D"),
      agent("E", { state: "PAUSED" }),
    );
    expect(fleet.excluded).toBe(4);
    expect(fleet.invalid).toBe(0);
    expect(fleet.devices.map((d) => d.id)).toEqual(["A"]);
  });
  it("counts duplicate or absent identifiers without double-counting delivery", () => {
    const fleet = inspect(
      agent("same"),
      queue({ queued: 42 }, "same"),
      agent("  "),
      null,
      {},
      false,
    );
    expect(fleet.invalid).toBe(5);
    expect(aggregate(fleet.devices, "queued")).toEqual({
      online: 1,
      reporting: 1,
      total: 0,
    });
  });
  it("separates an empty response from an unexpected document", () => {
    expect(inspectFleet([], stamp).invalid).toBe(0);
    expect(inspectFleet({ items: [] }, stamp).invalid).toBe(1);
  });
  it("keeps two computers with the same label distinct", () => {
    const values = inspect(
      agent("a", { name: "Sales" }),
      agent("b", { name: "Sales" }),
    ).devices;
    expect(values.map((d) => d.asset)).toEqual(["asset-a", "asset-b"]);
  });
  it("does not mutate the network response", () => {
    const source = agent();
    const before = structuredClone(source);
    inspect(source);
    expect(source).toEqual(before);
  });
  it("uses the last successful fetch timestamp without substituting the device time", () => {
    expect(inspect(health({ time: "1999-01-01" })).stamp).toBe(stamp);
  });
});

describe("Connection boundaries", () => {
  it("omits all old counters, platform, applied policy and sensor readings for offline devices", () => {
    const row = queue({ blocked: 3, queued: 12 });
    row.online = false;
    row.health.firewall_inputs = [{ state: "MISSING" }];
    const d = device(row);
    expect(d.status).toBe("Offline");
    expect(d.counts).toEqual({
      blocked: null,
      queued: null,
      quarantined: null,
      awaiting_seal: null,
    });
    expect(d.free).toBeNull();
    expect(d.used).toBeNull();
    expect(d.capacity).toBeNull();
    expect(d.platform).toBe("Unknown");
    expect(d.applied).toBeNull();
    expect(d.sources).toEqual([]);
    expect(codes(row)).toEqual(["offline"]);
  });
  it("requires the server online boolean", () => {
    for (const online of ["true", 1, null, undefined]) {
      expect(device(agent("A", { online })).online).toBe(false);
    }
  });
  it("does not classify an invalid heartbeat as healthy", () => {
    for (const last_heartbeat of [
      "yesterday",
      "2026-12-24T00:00:00",
      0,
      {},
      null,
    ]) {
      expect(codes(agent("A", { last_heartbeat }))).toContain("time");
    }
  });
  it("uses the newest visible receipt, including explicit offsets", () => {
    const row = agent("A", {
      sources: [
        null,
        { last_received: "2026-12-24T13:00:00+05:00" },
        { last_received: "not available" },
        { last_received: "2026-12-24T09:30:00.000Z" },
      ],
    });
    expect(device(row).received).toBe("2026-12-24T09:30:00.000Z");
  });
  it("does not infer a collector failure from limited case access", () => {
    const d = device(agent("A", { sources: [] }));
    expect(d.received).toBeNull();
    expect(d.status).toBe("Clear");
  });
});

describe("Queue and disk pressure", () => {
  it("rejects non-integer, negative, oversized and coerced counts", () => {
    for (const value of [
      null,
      undefined,
      "0",
      false,
      1.5,
      -1,
      Number.MAX_SAFE_INTEGER + 1,
      Infinity,
      NaN,
      {},
      [],
    ]) {
      expect(count(value)).toBeNull();
    }
    expect(count(0)).toBe(0);
    expect(count(Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
  });
  it.each([
    [0, "Urgent"],
    [50 * MiB - 1, "Urgent"],
    [50 * MiB, "Review"],
    [1024 * MiB - 1, "Review"],
    [1024 * MiB, "Clear"],
  ])("maps free space %i to %s", (free, status) => {
    expect(device(health({ disk_free: free })).status).toBe(status);
  });
  it.each([
    [79, "Clear"],
    [80, "Review"],
    [99, "Review"],
    [100, "Urgent"],
    [120, "Urgent"],
  ])("evaluates queue budget at %i percent", (bytes, status) => {
    expect(device(queue({ bytes })).status).toBe(status);
  });
  it("compares against the configured budget, not the allocated database file", () => {
    expect(
      device(queue({ bytes: 20, max_bytes: 200, allocated_bytes: 500 })).status,
    ).toBe("Clear");
  });
  it("reports missing budgets and counters explicitly", () => {
    expect(codes(queue({ max_bytes: 0, blocked: undefined }))).toEqual([
      "counts",
      "capacity-unknown",
    ]);
    expect(codes(health({ spool: null }))).toContain("counts");
    expect(codes(health({ disk_free: "1234" }))).toContain("disk-unknown");
  });
  it("distinguishes temporary delivery work from a blocked receipt", () => {
    expect(device(queue({ queued: 3 })).status).toBe("Pending");
    expect(device(queue({ awaiting_seal: 2 })).status).toBe("Pending");
    expect(device(queue({ quarantined: 1 })).status).toBe("Urgent");
    expect(device(queue({ blocked: 1 })).status).toBe("Urgent");
  });
  it("keeps all reasons and promotes urgent findings above missing metrics", () => {
    const row = queue({
      queued: 9,
      awaiting_seal: 1,
      blocked: 1,
      quarantined: 2,
      max_bytes: null,
    });
    expect(codes(row)).toEqual([
      "blocked",
      "quarantine",
      "capacity-unknown",
      "waiting",
      "sealing",
    ]);
  });
  it("preserves known zero counts while exposing partial coverage", () => {
    const fleet = inspect(
      agent(),
      queue({ queued: undefined }, "B"),
      agent("C", { online: false }),
    );
    expect(aggregate(fleet.devices, "queued")).toEqual({
      total: 0,
      reporting: 1,
      online: 2,
    });
  });
  it("has no numeric total if no current readings are available", () => {
    expect(aggregate([], "queued").total).toBeNull();
    expect(
      aggregate(inspect(agent("a", { online: false })).devices, "queued").total,
    ).toBeNull();
  });
  it("never rounds overflowed totals into a precise-looking number", () => {
    const fleet = inspect(
      queue({ queued: Number.MAX_SAFE_INTEGER }),
      queue({ queued: 1 }, "B"),
    );
    expect(aggregate(fleet.devices, "queued").total).toBeNull();
  });
});

describe("Source availability and policy", () => {
  it("counts malformed entries separately from inaccessible files", () => {
    const row = health({
      firewall_inputs: [
        null,
        0,
        { state: "READABLE" },
        { state: "MISSING" },
        { state: "UNREADABLE_OR_INVALID_STATUS" },
        { state: "NEW" },
      ],
    });
    expect(device(row).sources).toEqual([
      {
        kind: "Firewall",
        reported: 6,
        readable: 1,
        unavailable: 2,
        unknown: 3,
        inactive: 0,
      },
    ]);
    expect(codes(row)).toEqual(["Firewall-read", "Firewall-unknown"]);
  });
  it("treats an unconfigured list differently from a malformed one", () => {
    expect(codes(health({ network_inputs: [] }))).toEqual([]);
    expect(codes(health({ network_inputs: {} }))).toEqual([
      "network_inputs-invalid",
    ]);
  });
  it("distinguishes readable input files from active capture", () => {
    const row = health({
      network_inputs: [
        { state: "READABLE", sensor: { state: "RUNNING", fresh: true } },
        { state: "READABLE", sensor: { state: "RUNNING", fresh: false } },
        { state: "READABLE", sensor: { state: "STOPPED", fresh: true } },
        { state: "READABLE" },
      ],
    });
    expect(device(row).sources[0]).toMatchObject({ readable: 4, inactive: 2 });
    expect(codes(row)).toEqual(["Suricata-sensor"]);
  });
  it("tracks Zeek without assuming Suricata is installed", () => {
    expect(codes(health({ zeek_inputs: [{ state: "MISSING" }] }))).toEqual([
      "Zeek-read",
    ]);
  });
  it("recognizes absent health data as incomplete", () => {
    const d = device(agent("A", { health: null }));
    expect(d.status).toBe("Review");
    expect(d.findings.map((f) => f.code)).toContain("health-unknown");
  });
  it("flags policy lag in either direction and preserves version zero", () => {
    for (const version of [0, 1, 3]) {
      expect(codes(health({ config_version: version }))).toEqual([
        "policy-mismatch",
      ]);
    }
    expect(codes(health({ config_version: null }))).toEqual(["policy-unknown"]);
    expect(codes(health({ config_version: 2 }))).toEqual([]);
  });
  it("does not expose a private path found in an error key", () => {
    const row = health({ errors: { "sensitive-folder": "private message" } });
    expect(codes(row)).toEqual(["reported"]);
    expect(JSON.stringify(device(row))).not.toContain("sensitive-folder");
  });
});

describe("Finding a device", () => {
  const devices = inspect(
    agent("B", { name: "Reception" }),
    queue({ queued: 3 }, "A"),
    agent("C", { online: false }),
    queue({ queued: 1, blocked: 2 }, "D"),
    health({ errors: { sensor: "error" } }, "E"),
  ).devices;
  function ids(filter: Partial<Filter>) {
    return selectDevices(devices, { ...initialFilter, ...filter }).map(
      (d) => d.id,
    );
  }
  it("orders by operational priority and leaves the original order alone", () => {
    expect(ids({})).toEqual(["D", "C", "E", "A", "B"]);
    expect(devices.map((d) => d.id)).toEqual(["B", "A", "C", "D", "E"]);
  });
  it("orders queue counts descending and places unavailable counts last", () => {
    expect(ids({ order: "Queue" })).toEqual(["A", "D", "E", "B", "C"]);
  });
  it("uses server timestamps to find the oldest heartbeat", () => {
    const rows = inspect(
      agent("B", { last_heartbeat: null }),
      agent("C"),
      agent("A", { last_heartbeat: "2021-02-03T09:00:00Z" }),
    );
    expect(
      selectDevices(rows.devices, { ...initialFilter, order: "Heartbeat" }).map(
        (d) => d.id,
      ),
    ).toEqual(["A", "C", "B"]);
  });
  it("matches asset, label and operating system without matching case", () => {
    expect(ids({ search: "  ReCepT " })).toEqual(["B"]);
    expect(ids({ search: "ASSET-C" })).toEqual(["C"]);
    expect(ids({ search: "windows 11" })).toEqual(["D", "E", "A", "B"]);
  });
  it("intersects search, issue and category filters", () => {
    expect(
      ids({ category: "Urgent", topic: "Delivery", search: "pc" }),
    ).toEqual(["D"]);
    expect(ids({ category: "Clear", topic: "Sources" })).toEqual([]);
  });
});

describe("Baseline comparison", () => {
  it("ignores registry order and heartbeat refresh alone", () => {
    expect(
      compareFleet(
        inspect(agent("A"), agent("B")),
        inspect(
          agent("B", { last_heartbeat: "2026-12-25T12:00:00Z" }),
          agent("A"),
        ),
      ),
    ).toEqual([]);
  });
  it("records arrivals and removals even when the display name is reused", () => {
    const delta = compareFleet(
      inspect(agent("a", { name: "Desk" })),
      inspect(agent("b", { name: "Desk" })),
    );
    expect(delta.map((c) => [c.id, c.type])).toEqual([
      ["a", "Missing"],
      ["b", "Added"],
    ]);
  });
  it("retains issue changes under identical priority", () => {
    const [change] = compareFleet(
      inspect(queue({ blocked: 1 })),
      inspect(queue({ quarantined: 1 })),
    );
    expect(change.from).toBe("Urgent");
    expect(change.to).toBe("Urgent");
    expect(change.opened).toEqual(["Quarantined records"]);
    expect(change.closed).toEqual(["Blocked records"]);
  });
  it("shows queue movement for stable pending status", () => {
    expect(
      compareFleet(
        inspect(queue({ queued: 17 })),
        inspect(queue({ queued: 10 })),
      )[0].queueDelta,
    ).toBe(-7);
  });
  it("does not claim an offline transition cleared delivery errors", () => {
    const [change] = compareFleet(
      inspect(queue({ queued: 15, blocked: 3 })),
      inspect(agent("A", { online: false })),
    );
    expect(change.closed).toEqual([]);
    expect(change.opened).toEqual([]);
    expect(change.queueDelta).toBeNull();
    expect(change.to).toBe("Offline");
  });
});

describe("Filtered report and display", () => {
  it("preserves the captured baseline when health data changes in place", () => {
    const source = queue({ queued: 20 });
    source.health.zeek_inputs = [{ state: "READABLE" }];
    const baseline = inspect(source);
    source.health.spool.queued = 3;
    source.health.zeek_inputs[0].state = "MISSING";
    const current = inspect(source);
    expect(baseline.devices[0].sources[0].readable).toBe(1);
    expect(current.devices[0].sources[0].readable).toBe(0);
    expect(compareFleet(baseline, current)).toMatchObject([
      {
        from: "Pending",
        to: "Review",
        queueDelta: -17,
        opened: ["Zeek inputs inaccessible"],
      },
    ]);
  });

  it("keeps exported snapshots independent of subsequent UI changes", () => {
    const source = health({
      firewall_inputs: [{ state: "MISSING" }],
      errors: { transport: "sensitive diagnostic" },
    });
    const fleet = inspect(source);
    const report = summaryReport(fleet, fleet.devices);
    const exported = report.endpoints[0];
    fleet.devices[0].counts.blocked = 99;
    fleet.devices[0].sources[0].unavailable = 0;
    fleet.devices[0].findings.length = 0;
    expect(exported.queue.blocked).toBe(0);
    expect(exported.input_groups[0].unavailable).toBe(1);
    expect(exported.findings).toEqual(["reported", "Firewall-read"]);
    expect(report.observed_at).toBe(stamp);
  });

  it("only exports selected records and omits private health fields", () => {
    const row = health({
      errors: { secret: "private reason" },
      endpoint: { os: "sensitive-os" },
      network_inputs: [{ state: "READABLE", path: "secret file" }],
    });
    row.name = "secret name";
    row.configuration = { token: "secret" };
    const fleet = inspect(row, queue({ blocked: 8 }, "B"));
    const report = summaryReport(fleet, [fleet.devices[0]]);
    expect(report.scope).toEqual({
      active: 2,
      selected: 1,
      excluded: 0,
      invalid: 0,
    });
    expect(report.endpoints[0].collector_id).toBe("A");
    expect(report.counters.blocked.total).toBe(0);
    expect(JSON.stringify(report)).not.toMatch(
      /secret|private reason|sensitive-os|asset-B/,
    );
  });
  it("labels stale data and disables downloading it", () => {
    const markup = panel([agent()], true);
    expect(markup).toContain("Previous snapshot");
    expect(markup).toContain("Refresh failed");
    expect(markup.match(/disabled=""/g)).toHaveLength(2);
  });
  it("escapes untrusted display text and encodes asset links", () => {
    const markup = panel([
      agent("A", { name: "<img src=x>", asset_id: "x&other=1" }),
    ]);
    expect(markup).not.toContain("<img src=x>");
    expect(markup).toContain("&lt;img src=x&gt;");
    expect(markup).toContain("#evidence?asset=x%26other%3D1");
  });
  it("never navigates to a global evidence view for a missing asset ID", () => {
    expect(panel([agent("A", { asset_id: "" })])).not.toContain("#evidence");
  });
  it("bounds the initial page and indicates how many pages exist", () => {
    const html = panel(Array.from({ length: 17 }, (_, i) => agent(String(i))));
    expect(html).toContain("Page 1 of 3");
    expect(html.match(/Browse this computer/g)).toHaveLength(8);
  });
  it("renders an empty state and no misleading zero total", () => {
    const markup = panel([]);
    expect(markup).toContain("No active endpoints");
    expect(markup).toContain("Unknown");
  });
});
