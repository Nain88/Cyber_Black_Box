import React, { useMemo, useState } from "react";
import {
  Activity,
  ArrowDownToLine,
  ChevronDown,
  GitCompare,
  RotateCcw,
} from "lucide-react";
import { bytes, downloadJson, routeQuery, utc, type Row } from "./lib";
import {
  aggregate,
  categories,
  compareFleet,
  counters,
  initialFilter,
  inspectFleet,
  selectDevices,
  summaryReport,
  topics,
  type Device,
  type Filter,
  type Fleet,
  type Counter,
} from "./fleet";
import "./fleet.css";

const labels: Record<Counter, string> = {
  queued: "Queued",
  awaiting_seal: "Awaiting seal",
  blocked: "Blocked",
  quarantined: "Quarantined",
};
const pageSize = 8;
function number(n: number | null) {
  return n === null ? "Unknown" : n.toLocaleString();
}
function date(stamp: string | null) {
  return stamp ? utc(stamp) : "Unavailable";
}

function Delivery({ devices }: { devices: Device[] }) {
  return (
    <dl
      className="fleet-stats"
      aria-label="Delivery totals for filtered devices"
    >
      {counters.map((k) => {
        const { total, online, reporting } = aggregate(devices, k);
        return (
          <div key={k}>
            <dt>{labels[k]}</dt>
            <dd>{number(total)}</dd>
            <small>
              {reporting} of {online} online reporting
            </small>
          </div>
        );
      })}
    </dl>
  );
}
function Details({ device: d }: { device: Device }) {
  return (
    <div className="fleet-body">
      <div className="fleet-facts">
        <span>
          Collector ID<strong>{d.id}</strong>
        </span>
        <span>
          Asset ID<strong>{d.asset || "Unavailable"}</strong>
        </span>
        <span>
          Heartbeat<strong>{date(d.heartbeat)}</strong>
        </span>
        <span>
          Last visible evidence
          <strong>{d.received ? date(d.received) : "None visible"}</strong>
        </span>
      </div>
      {d.online && (
        <>
          <div className="fleet-facts">
            {counters.map((k) => (
              <span key={k}>
                {labels[k]}
                <strong>{number(d.counts[k])}</strong>
              </span>
            ))}
            <span>
              Free space<strong>{bytes(d.free)}</strong>
            </span>
            <span>
              Queue usage
              <strong>
                {bytes(d.used)} / {bytes(d.capacity)}
              </strong>
            </span>
            <span>
              Policy on server<strong>{number(d.expected)}</strong>
            </span>
            <span>
              Applied policy<strong>{number(d.applied)}</strong>
            </span>
          </div>
          {d.sources.length > 0 ? (
            <ul className="fleet-inputs">
              {d.sources.map((s) => (
                <li key={s.kind}>
                  <strong>{s.kind}</strong> · {s.readable}/{s.reported} readable
                  {s.unavailable > 0 && " · " + s.unavailable + " inaccessible"}
                  {s.unknown > 0 && " · " + s.unknown + " unknown"}
                  {s.inactive > 0 &&
                    " · " + s.inactive + " capture unconfirmed"}
                </li>
              ))}
            </ul>
          ) : (
            <p>No file input groups reported.</p>
          )}
        </>
      )}
      {d.findings.length ? (
        <ul className="fleet-actions">
          {d.findings.map((issue) => (
            <li key={issue.code}>
              <strong data-level={issue.level}>{issue.title}</strong>
              <span>{issue.action}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p>
          No issues detected in reported metrics. Check evidence coverage
          separately.
        </p>
      )}
      {d.asset && (
        <a href={"#" + routeQuery("evidence", { asset: d.asset })}>
          Browse this computer’s evidence →
        </a>
      )}
    </div>
  );
}

function DeviceRow({ device: d }: { device: Device }) {
  return (
    <details className="fleet-row">
      <summary>
        <span className="fleet-name">
          <strong>{d.name}</strong>
          <small>
            {d.online ? d.platform : "Offline"} · {d.id.slice(0, 12)}
          </small>
        </span>
        <span data-level={d.status}>{d.status}</span>
        <span className="fleet-reason">
          {d.findings[0]?.title ?? "No reported issues"}
          {d.findings.length > 1 && " +" + (d.findings.length - 1)}
        </span>
        <ChevronDown aria-hidden size={16} />
      </summary>
      <Details device={d} />
    </details>
  );
}

function Comparison({
  baseline,
  current,
}: {
  baseline: Fleet;
  current: Fleet;
}) {
  const changes = compareFleet(baseline, current);
  return (
    <details className="fleet-diff" open>
      <summary>
        Changes across all endpoints since {date(baseline.stamp)} (
        {changes.length})
      </summary>
      <p>
        Compares priority, issue types and queued records. Missing means absent
        from the active list. Offline transitions suspend queue comparisons.
      </p>
      {changes.length === 0 ? (
        <p>No changes in these measures.</p>
      ) : (
        <ul>
          {changes.map((c) => (
            <li key={c.id}>
              <strong>
                {c.name} · {c.id.slice(0, 12)}
              </strong>
              <span>
                {c.from ?? "Absent"} → {c.to ?? "Absent"}
              </span>
              {!!c.queueDelta && (
                <span>
                  Queue {c.queueDelta > 0 ? "+" : ""}
                  {c.queueDelta}
                </span>
              )}
              {c.opened.length > 0 && (
                <span>New issues · {c.opened.join(", ")}</span>
              )}
              {c.closed.length > 0 && (
                <span>No longer reported · {c.closed.join(", ")}</span>
              )}
            </li>
          ))}
        </ul>
      )}
    </details>
  );
}

type Props = { rows: Row[]; stamp: string; stale: boolean };
export function FleetPanel({ rows, stamp, stale }: Props) {
  const fleet = useMemo(() => inspectFleet(rows, stamp), [rows, stamp]);
  const [filter, setFilter] = useState<Filter>(initialFilter);
  const [baseline, setBaseline] = useState<Fleet | null>(null);
  const [page, setPage] = useState(0);
  const devices = useMemo(
    () => selectDevices(fleet.devices, filter),
    [fleet, filter],
  );
  const pages = Math.ceil(devices.length / pageSize);
  const current = Math.max(0, Math.min(page, pages - 1));
  const start = current * pageSize;
  function update(patch: Partial<Filter>) {
    setFilter((previous) => ({ ...previous, ...patch }));
    setPage(0);
  }
  const urgent = fleet.devices.filter((d) => d.status === "Urgent").length;
  const review = fleet.devices.filter(
    (d) => d.status === "Review" || d.status === "Offline",
  ).length;
  return (
    <details className="fleet">
      <summary>
        <Activity size={18} aria-hidden />
        <strong>Collector health</strong>
        {stale ? (
          <span data-level="Review">Previous snapshot</span>
        ) : (
          <>
            <span data-level={urgent ? "Urgent" : ""}>{urgent} urgent</span>
            <span>{review} offline or need review</span>
          </>
        )}
        <ChevronDown size={18} aria-hidden />
      </summary>
      <div className="fleet-content">
        {stale && (
          <p role="alert">
            Refresh failed. These readings are from the previous snapshot.
            Comparison and downloads are paused.
          </p>
        )}
        {fleet.invalid > 0 && (
          <p role="alert">
            {fleet.invalid} invalid or duplicate entries omitted.
          </p>
        )}
        <p>
          Snapshot {date(stamp)} · {fleet.devices.length} active ·{" "}
          {fleet.excluded} imports or inactive identities excluded. Offline
          readings are omitted from totals.
        </p>
        <div className="fleet-filters">
          <label>
            Find computer
            <input
              type="search"
              value={filter.search}
              placeholder="Name, ID or platform"
              onChange={(e) => update({ search: e.target.value })}
            />
          </label>
          <label>
            Priority
            <select
              value={filter.category}
              onChange={(e) =>
                update({ category: e.target.value as Filter["category"] })
              }
            >
              <option>All</option>
              {categories.map((c) => (
                <option key={c}>{c}</option>
              ))}
            </select>
          </label>
          <label>
            Issue area
            <select
              value={filter.topic}
              onChange={(e) =>
                update({ topic: e.target.value as Filter["topic"] })
              }
            >
              <option>All</option>
              {topics.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </label>
          <label>
            Sort by
            <select
              value={filter.order}
              onChange={(e) =>
                update({ order: e.target.value as Filter["order"] })
              }
            >
              <option>Priority</option>
              <option>Name</option>
              <option value="Queue">Largest queue</option>
              <option value="Heartbeat">Oldest heartbeat</option>
            </select>
          </label>
          <button
            type="button"
            className="secondary small"
            onClick={() => update(initialFilter)}
          >
            <RotateCcw size={14} />
            Reset
          </button>
        </div>
        <Delivery devices={devices} />
        <div className="fleet-tools">
          <strong>
            {devices.length} of {fleet.devices.length} endpoints
          </strong>
          <button
            className="secondary small"
            type="button"
            disabled={
              !baseline && (stale || !fleet.devices.length || !!fleet.invalid)
            }
            onClick={() => setBaseline(baseline ? null : fleet)}
          >
            <GitCompare size={15} />
            {baseline ? "Clear baseline" : "Set baseline"}
          </button>
          <button
            type="button"
            className="secondary small"
            disabled={stale || !devices.length}
            onClick={() =>
              downloadJson(
                "collector-health-" + stamp.slice(0, 10) + ".json",
                summaryReport(fleet, devices),
              )
            }
          >
            <ArrowDownToLine size={15} />
            Download filtered JSON
          </button>
        </div>
        <p>
          Reports include computer IDs and timestamps. Names, paths and raw
          errors are excluded. Baselines stay in this view until cleared or you
          leave the page.
        </p>
        {baseline &&
          !stale &&
          (fleet.invalid ? (
            <p>
              Comparison paused until the registry returns a valid snapshot.
            </p>
          ) : (
            <Comparison baseline={baseline} current={fleet} />
          ))}
        {devices.length === 0 ? (
          <p role="status">No active endpoints match these filters.</p>
        ) : (
          devices
            .slice(start, start + pageSize)
            .map((d) => <DeviceRow key={d.id} device={d} />)
        )}
        {pages > 1 && (
          <nav className="fleet-pages" aria-label="Collector health pages">
            <button
              type="button"
              className="secondary small"
              disabled={current === 0}
              onClick={() => setPage(current - 1)}
            >
              Previous
            </button>
            <span>
              Page {current + 1} of {pages}
            </span>
            <button
              type="button"
              className="secondary small"
              disabled={current + 1 >= pages}
              onClick={() => setPage(current + 1)}
            >
              Next
            </button>
          </nav>
        )}
      </div>
    </details>
  );
}
