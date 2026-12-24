import { isLiveEndpoint, type Row } from "./lib";

export const categories = [
  "Urgent",
  "Offline",
  "Review",
  "Pending",
  "Clear",
] as const;
export type Category = (typeof categories)[number];
export type Topic =
  | "Connection"
  | "Delivery"
  | "Storage"
  | "Sources"
  | "Policy";
export const topics: Topic[] = [
  "Connection",
  "Delivery",
  "Storage",
  "Sources",
  "Policy",
];
export const counters = [
  "queued",
  "awaiting_seal",
  "blocked",
  "quarantined",
] as const;
export type Counter = (typeof counters)[number];
export type Counts = Record<Counter, number | null>;
export type Finding = {
  code: string;
  topic: Topic;
  level: Exclude<Category, "Clear">;
  title: string;
  action: string;
};
export type Source = {
  kind: string;
  reported: number;
  readable: number;
  unavailable: number;
  unknown: number;
  inactive: number;
};
export type Device = {
  id: string;
  asset: string;
  name: string;
  platform: string;
  heartbeat: string | null;
  online: boolean;
  status: Category;
  findings: Finding[];
  sources: Source[];
  counts: Counts;
  free: number | null;
  used: number | null;
  capacity: number | null;
  received: string | null;
  expected: number | null;
  applied: number | null;
};
export type Fleet = {
  devices: Device[];
  stamp: string;
  excluded: number;
  invalid: number;
};
export type Filter = {
  search: string;
  category: Category | "All";
  topic: Topic | "All";
  order: "Priority" | "Name" | "Queue" | "Heartbeat";
};
export const initialFilter: Filter = {
  search: "",
  category: "All",
  topic: "All",
  order: "Priority",
};

function record(value: unknown): value is Row {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function text(value: unknown) {
  return typeof value === "string" ? value.trim() : "";
}
export function count(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : null;
}
function timestamp(value: unknown) {
  const raw = text(value);
  if (
    !/^\d{4}-\d{2}-\d{2}T\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(raw)
  )
    return null;
  const n = Date.parse(raw);
  return Number.isFinite(n) ? new Date(n).toISOString() : null;
}
function latestVisible(items: unknown) {
  if (!Array.isArray(items)) return null;
  let last: string | null = null;
  for (const row of items) {
    const at = timestamp(row?.last_received);
    if (at && (!last || Date.parse(at) > Date.parse(last))) last = at;
  }
  return last;
}

const groups = [
  ["firewall_inputs", "Firewall"],
  ["network_inputs", "Suricata"],
  ["zeek_inputs", "Zeek"],
] as const;

function sourceSummary(kind: string, inputs: unknown[]): Source {
  let readable = 0,
    unavailable = 0,
    unknown = 0,
    inactive = 0;
  for (const input of inputs) {
    if (!record(input)) {
      unknown++;
      continue;
    }
    if (input?.state === "READABLE") {
      readable++;
      if (
        input.sensor != null &&
        (!record(input.sensor) ||
          input.sensor.fresh !== true ||
          input.sensor.state !== "RUNNING")
      )
        inactive++;
    } else if (
      ["MISSING", "UNREADABLE_OR_INVALID_STATUS"].includes(input?.state)
    ) {
      unavailable++;
    } else {
      unknown++;
    }
  }
  return {
    kind,
    reported: inputs.length,
    readable,
    unavailable,
    unknown,
    inactive,
  };
}

function evaluate(d: Device, h: Row): Finding[] {
  const issues: Finding[] = [];
  function add(
    code: string,
    topic: Topic,
    level: Finding["level"],
    title: string,
    action: string,
  ) {
    issues.push({ code, topic, level, title, action });
  }
  // Historical counters should never contribute to a current operational total.
  if (!d.online) {
    add(
      "offline",
      "Connection",
      "Offline",
      d.heartbeat ? "Heartbeat expired" : "No usable heartbeat",
      "Check the device, collector process and receiver address. Confirm connectivity before troubleshooting individual sources.",
    );
    return issues;
  }
  if (!d.heartbeat)
    add(
      "time",
      "Connection",
      "Review",
      "Heartbeat timestamp unavailable",
      "Refresh the registry and verify time synchronization.",
    );
  const q = d.counts;
  if (counters.some((k) => q[k] === null))
    add(
      "counts",
      "Delivery",
      "Review",
      "Incomplete queue counters",
      "Check the agent version and inspect its local delivery status.",
    );
  if (q.blocked)
    add(
      "blocked",
      "Delivery",
      "Urgent",
      "Blocked records",
      "Review rejected receipts on the endpoint. Preserve the queue while correcting the source or policy.",
    );
  if (q.quarantined)
    add(
      "quarantine",
      "Delivery",
      "Urgent",
      "Quarantined records",
      "Review the preservation error and reconcile with the original source before retrying.",
    );
  if (q.queued)
    add(
      "waiting",
      "Delivery",
      "Pending",
      "Waiting to send",
      "Compare the count after another polling cycle. If it keeps growing, check receiver availability.",
    );
  if (q.awaiting_seal)
    add(
      "sealing",
      "Delivery",
      "Pending",
      "Waiting for sealing",
      "Check pending receipts and background processing on the main server.",
    );
  if (d.free === null)
    add(
      "disk-unknown",
      "Storage",
      "Review",
      "Free space unavailable",
      "Check the volume hosting the local queue.",
    );
  else if (d.free < 50 * 1024 ** 2)
    add(
      "disk-critical",
      "Storage",
      "Urgent",
      "Below the 50 MiB queue reserve",
      "Free space outside the evidence queue. Verify that collection resumes.",
    );
  else if (d.free < 1024 ** 3)
    add(
      "disk-low",
      "Storage",
      "Review",
      "Less than 1 GiB free",
      "Review disk growth before the collector reaches its reserve.",
    );
  if (d.used === null || !d.capacity)
    add(
      "capacity-unknown",
      "Storage",
      "Review",
      "Queue capacity unavailable",
      "Check the local spool configuration and disk budget.",
    );
  else if (d.used >= d.capacity)
    add(
      "capacity-full",
      "Storage",
      "Urgent",
      "Queue budget exhausted",
      "Restore delivery and confirm receipt processing. Keep unsent evidence intact.",
    );
  else if (d.used / d.capacity >= 0.8)
    add(
      "capacity-low",
      "Storage",
      "Review",
      "Queue at least 80% full",
      "Check delivery rate and available disk space.",
    );
  if (d.expected !== null) {
    if (d.applied === null)
      add(
        "policy-unknown",
        "Policy",
        "Review",
        "Policy version unavailable",
        "Confirm the agent reports signed configuration updates.",
      );
    else if (d.applied !== d.expected)
      add(
        "policy-mismatch",
        "Policy",
        "Review",
        "Policy versions differ",
        "Allow another heartbeat. Verify the approved paths and channels on both systems.",
      );
  }
  if (!record(h.errors))
    add(
      "health-unknown",
      "Sources",
      "Review",
      "Error status unavailable",
      "Check the endpoint health response before assuming all inputs work.",
    );
  else if (Object.keys(h.errors).length)
    add(
      "reported",
      "Sources",
      "Review",
      "Collector reported errors",
      "Inspect collector diagnostics locally. Error text can contain private file paths.",
    );
  for (const [key, label] of groups) {
    if (h[key] != null && !Array.isArray(h[key]))
      add(
        key + "-invalid",
        "Sources",
        "Review",
        label + " input list unavailable",
        "Check the format of this collector’s health response.",
      );
  }
  for (const s of d.sources) {
    if (s.unavailable)
      add(
        s.kind + "-read",
        "Sources",
        "Review",
        s.kind + " inputs inaccessible",
        "Confirm the configured log exists and the collector account has approved read access.",
      );
    if (s.unknown)
      add(
        s.kind + "-unknown",
        "Sources",
        "Review",
        s.kind + " status unknown",
        "Inspect the status format with the endpoint administrator.",
      );
    if (s.inactive)
      add(
        s.kind + "-sensor",
        "Sources",
        "Review",
        s.kind + " capture unconfirmed",
        "Verify sensor status and the last update. A readable file can contain old observations.",
      );
  }
  return issues.sort(
    (a, b) => categories.indexOf(a.level) - categories.indexOf(b.level),
  );
}

function assess(row: Row): Device {
  const online = row.online === true;
  const h = online && record(row.health) ? row.health : {};
  const spool = record(h.spool) ? h.spool : {};
  const sources: Source[] = [];
  for (const [field, kind] of groups) {
    const list = h[field];
    if (Array.isArray(list) && list.length)
      sources.push(sourceSummary(kind, list));
  }
  const d: Device = {
    id: text(row.id),
    asset: text(row.asset_id),
    name: text(row.name) || "Unnamed endpoint",
    platform: text(h.endpoint?.os) || text(h.platform) || "Unknown",
    heartbeat: timestamp(row.last_heartbeat),
    online,
    status: "Clear",
    findings: [],
    sources,
    counts: {
      queued: count(spool.queued),
      awaiting_seal: count(spool.awaiting_seal),
      blocked: count(spool.blocked),
      quarantined: count(spool.quarantined),
    },
    free: count(h.disk_free),
    used: count(spool.bytes),
    capacity: count(spool.max_bytes),
    received: latestVisible(row.sources),
    expected: count(row.config_version),
    applied: count(h.config_version),
  };
  d.findings = evaluate(d, h);
  d.status = d.findings[0]?.level ?? "Clear";
  return d;
}

export function inspectFleet(rows: unknown, stamp: string): Fleet {
  const devices: Device[] = [];
  let excluded = 0,
    invalid = 0;
  const seen = new Set<string>();
  if (!Array.isArray(rows)) return { devices, stamp, excluded, invalid: 1 };
  for (const row of rows) {
    if (!record(row) || !text(row.state)) {
      invalid++;
      continue;
    }
    if (!isLiveEndpoint(row)) {
      excluded++;
      continue;
    }
    const id = text(row.id);
    if (!id || seen.has(id)) {
      invalid++;
      continue;
    }
    seen.add(id);
    devices.push(assess(row));
  }
  return { devices, stamp, excluded, invalid };
}

function compareNullable(
  a: number | null,
  b: number | null,
  descending = false,
) {
  if (a === null) return b === null ? 0 : 1;
  if (b === null) return -1;
  return descending ? b - a : a - b;
}
export function selectDevices(devices: Device[], filter: Filter) {
  const query = filter.search.trim().toLowerCase();
  return devices
    .filter((d) => {
      if (filter.category !== "All" && d.status !== filter.category)
        return false;
      if (
        filter.topic !== "All" &&
        !d.findings.some((issue) => issue.topic === filter.topic)
      )
        return false;
      return (
        !query ||
        [d.id, d.asset, d.name, d.platform].some((x) =>
          x.toLowerCase().includes(query),
        )
      );
    })
    .sort((a, b) => {
      let diff = 0;
      if (filter.order === "Priority")
        diff = categories.indexOf(a.status) - categories.indexOf(b.status);
      if (filter.order === "Queue")
        diff = compareNullable(a.counts.queued, b.counts.queued, true);
      if (filter.order === "Heartbeat")
        diff = compareNullable(
          a.heartbeat ? Date.parse(a.heartbeat) : null,
          b.heartbeat ? Date.parse(b.heartbeat) : null,
        );
      return diff || a.name.localeCompare(b.name) || a.id.localeCompare(b.id);
    });
}

export function aggregate(devices: Device[], key: Counter) {
  let sum = 0,
    reporting = 0,
    online = 0;
  for (const d of devices) {
    if (!d.online) continue;
    online++;
    const n = d.counts[key];
    if (n !== null) {
      sum += n;
      reporting++;
    }
  }
  return {
    total: reporting && Number.isSafeInteger(sum) ? sum : null,
    reporting,
    online,
  };
}

export type Change = {
  id: string;
  name: string;
  type: "Added" | "Missing" | "Changed";
  from: Category | null;
  to: Category | null;
  opened: string[];
  closed: string[];
  queueDelta: number | null;
};
export function compareFleet(before: Fleet, after: Fleet): Change[] {
  const old = new Map(before.devices.map((d) => [d.id, d]));
  const current = new Map(after.devices.map((d) => [d.id, d]));
  const ids = new Set([...old.keys(), ...current.keys()]);
  const changes: Change[] = [];
  for (const id of ids) {
    const a = old.get(id),
      b = current.get(id);
    const comparable = a?.online && b?.online;
    const difference = (x: Device, y: Device) =>
      x.findings
        .filter((f) => !y.findings.some((g) => g.code === f.code))
        .map((f) => f.title);
    const opened = comparable ? difference(b, a) : [];
    const closed = comparable ? difference(a, b) : [];
    const left = a?.counts.queued,
      right = b?.counts.queued;
    const queueDelta =
      comparable && left != null && right != null ? right - left : null;
    if (
      a &&
      b &&
      a.status === b.status &&
      !opened.length &&
      !closed.length &&
      !queueDelta
    )
      continue;
    changes.push({
      id,
      name: b?.name ?? a!.name,
      type: !a ? "Added" : !b ? "Missing" : "Changed",
      from: a?.status ?? null,
      to: b?.status ?? null,
      opened,
      closed,
      queueDelta,
    });
  }
  return changes;
}

// Construct an explicit allowlist. Never include raw health, names, paths or credentials.
export function summaryReport(fleet: Fleet, devices: Device[]) {
  return {
    schema: "cbb.collector-health.v1",
    observed_at: fleet.stamp,
    scope: {
      active: fleet.devices.length,
      selected: devices.length,
      excluded: fleet.excluded,
      invalid: fleet.invalid,
    },
    counters: Object.fromEntries(
      counters.map((k) => [k, aggregate(devices, k)]),
    ),
    endpoints: devices.map((d) => ({
      collector_id: d.id,
      asset_id: d.asset || null,
      online: d.online,
      status: d.status,
      heartbeat: d.heartbeat,
      last_visible_evidence: d.received,
      findings: d.findings.map((f) => f.code),
      queue: { ...d.counts },
      free_bytes: d.free,
      used_bytes: d.used,
      budget_bytes: d.capacity,
      input_groups: d.sources.map((s) => ({ ...s })),
      policy: { expected: d.expected, applied: d.applied },
    })),
  };
}
