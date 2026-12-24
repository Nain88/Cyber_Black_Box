// Optional browser acceptance check. Run against a built web/dist directory.
// All application requests are intercepted. No live dashboard or account is used.
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const { chromium } = require("playwright-core");
const origin = "http://127.0.0.1:8765";
const dist = path.resolve(__dirname, "../dist");
const stamp = "2026-12-24T08:00:00Z";
function collector(n) {
  return {
    id: "collector-" + n,
    asset_id: "asset-" + n,
    name: "Computer " + n,
    online: true,
    last_heartbeat: stamp,
    state: "ACTIVE",
    config_version: 1,
    configuration: { paths: [] },
    sources: [],
    health: {
      config_version: 1,
      disk_free: 2 ** 32,
      platform: "win32",
      endpoint: { hostname: "private-hostname", os: "Windows 11" },
      spool: {
        bytes: 0,
        max_bytes: 2048,
        blocked: 0,
        queued: 0,
        quarantined: 0,
        awaiting_seal: 0,
      },
      errors: {},
      network_inputs: [{ path: "private-file", state: "READABLE" }],
    },
  };
}
function fixtures() {
  const fleet = Array.from({ length: 12 }, (_, i) => collector(i));
  fleet[0].name = "Finance PC";
  fleet[0].health.spool.queued = 17;
  fleet[0].health.spool.blocked = 2;
  fleet[0].health.errors = { "private-file": "private-error" };
  fleet[1].online = false;
  fleet[1].health.spool.blocked = 888;
  fleet[2].state = "REVOKED";
  fleet[3].health.kind = "offline-import";
  return fleet;
}

async function setup(page) {
  const registry = { rows: fixtures(), failure: false };
  const errors = [];
  const unexpected = [];
  page.setDefaultTimeout(15000);
  page.on("pageerror", (e) => errors.push(e.message));
  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== origin || request.method() !== "GET") {
      unexpected.push(request.method() + " " + url.pathname);
      return route.abort();
    }
    const p = url.pathname;
    if (p === "/")
      return route.fulfill({ path: path.join(dist, "index.html") });
    if (/^\/assets\/[\w.-]+$/.test(p))
      return route.fulfill({ path: path.join(dist, p) });
    if (p.endsWith("/status"))
      return route.fulfill({
        json: { mode: "virtual", setup_required: false, deployment_id: "demo" },
      });
    if (p.endsWith("/auth/me"))
      return route.fulfill({
        json: {
          user: { id: "qa", role: "investigator", username: "Review" },
          csrf: "demo",
        },
      });
    if (p.endsWith("/collectors")) {
      if (registry.failure)
        return route.fulfill({
          status: 503,
          json: { detail: "Simulated timeout" },
        });
      return route.fulfill({ json: registry.rows });
    }
    return route.fulfill({ json: { items: [] } });
  });
  await page.goto(origin + "/#collectors");
  const panel = page.locator("details.fleet");
  await panel.locator(":scope > summary").press("Enter");
  await panel.getByText("10 of 10 endpoints").waitFor();
  return { registry, panel, errors, unexpected };
}

async function checkFilters(panel) {
  const rows = panel.locator(".fleet-row");
  assert.equal(await rows.count(), 8);
  await panel.getByRole("button", { name: "Next" }).click();
  assert.equal(await rows.count(), 2);
  await panel.getByRole("button", { name: "Previous" }).click();
  await panel
    .getByRole("combobox", { name: "Priority", exact: true })
    .selectOption("Offline");
  assert.equal(await rows.count(), 1);
  assert.match(await rows.first().innerText(), /Computer 1\b/);
  await panel.getByLabel("Issue area").selectOption("Storage");
  await panel.getByText("No active endpoints match these filters.").waitFor();
  assert.equal(
    await panel
      .getByRole("button", { name: "Download filtered JSON" })
      .isDisabled(),
    true,
  );
  await panel.getByRole("button", { name: "Reset" }).click();
  await panel.getByLabel("Sort by").selectOption("Queue");
  assert.match(await rows.first().innerText(), /Finance PC/);
  await panel.getByLabel("Find computer").fill("finance");
  assert.equal(await rows.count(), 1);
  await rows.first().locator("summary").click();
  await rows.first().getByText("Blocked records", { exact: true }).waitFor();
  assert.equal(
    await rows.first().getByRole("link").getAttribute("href"),
    "#evidence?asset=asset-0",
  );
}

async function checkExport(page, panel) {
  const pending = page.waitForEvent("download");
  await panel.getByRole("button", { name: "Download filtered JSON" }).click();
  const download = await pending;
  const content = await fs.readFile(await download.path(), "utf8");
  const report = JSON.parse(content);
  assert.equal(report.scope.active, 10);
  assert.equal(report.scope.selected, 1);
  assert.equal(report.scope.excluded, 2);
  assert.equal(report.endpoints.length, 1);
  assert.equal(report.endpoints[0].collector_id, "collector-0");
  assert.equal(report.counters.blocked.total, 2);
  assert.equal(report.counters.queued.total, 17);
  assert.doesNotMatch(content, /private-|Finance PC|888/);
  await download.delete();
}

async function checkRefresh(page, panel, registry) {
  await panel.getByRole("button", { name: "Set baseline" }).click();
  registry.rows[0].health.spool.queued = 5;
  registry.rows[0].health.spool.blocked = 0;
  registry.rows[0].health.errors = {};
  const refresh = page
    .getByRole("button", { name: "Refresh", exact: true })
    .first();
  await refresh.click();
  const comparison = panel.locator(".fleet-diff");
  await comparison.getByText("Queue -12").waitFor();
  assert.match(await comparison.innerText(), /Urgent → Pending/);
  registry.failure = true;
  await refresh.click();
  await panel.getByText("Previous snapshot", { exact: true }).waitFor();
  assert.equal(
    await panel
      .getByRole("button", { name: "Download filtered JSON" })
      .isDisabled(),
    true,
  );
  assert.equal(await comparison.count(), 0);
  registry.failure = false;
  await refresh.click();
  await comparison.getByText("Queue -12").waitFor();
  await panel.getByRole("button", { name: "Clear baseline" }).click();
  assert.equal(await comparison.count(), 0);
}

async function checkAllPages(page, panel) {
  // All matching devices must be exported, even when the table is paginated.
  await panel.getByRole("button", { name: "Reset" }).click();
  await panel.getByRole("button", { name: "Next" }).click();
  const pending = page.waitForEvent("download");
  await panel.getByRole("button", { name: "Download filtered JSON" }).click();
  const download = await pending;
  const content = await fs.readFile(await download.path(), "utf8");
  const report = JSON.parse(content);
  assert.equal(report.scope.selected, 10);
  assert.equal(report.endpoints.length, 10);
  const ids = new Set(report.endpoints.map((d) => d.collector_id));
  assert.equal(ids.size, 10);
  assert.ok(!ids.has("collector-2"));
  assert.ok(!ids.has("collector-3"));
  const offline = report.endpoints.find(
    (d) => d.collector_id === "collector-1",
  );
  assert.equal(offline.status, "Offline");
  assert.equal(offline.queue.blocked, null);
  assert.equal(report.counters.blocked.total, 0);
  assert.equal(report.counters.blocked.online, 9);
  assert.equal(report.counters.blocked.reporting, 9);
  assert.equal(report.counters.queued.total, 5);
  await download.delete();
}

async function checkMembership(page, panel, registry) {
  const refresh = page
    .getByRole("button", { name: "Refresh", exact: true })
    .first();
  const baseline = panel.getByRole("button", { name: "Set baseline" });
  await baseline.click();
  // A refresh can remove every row on the last page.
  const previous = registry.rows;
  registry.rows = [previous[0], collector(42)];
  await refresh.click();
  await panel.getByText("2 of 2 endpoints").waitFor();
  assert.equal(await panel.locator(".fleet-row").count(), 2);
  assert.equal(await panel.getByRole("button", { name: "Next" }).count(), 0);
  const changes = panel.locator(".fleet-diff");
  const text = await changes.innerText();
  assert.match(text, /Absent → Clear/);
  assert.match(text, /Offline → Absent/);
  assert.match(text, /Computer 42/);
  // Incomplete identity sets must not be interpreted as removals.
  registry.rows.push(collector(42));
  await refresh.click();
  await panel.getByText(/Comparison paused/).waitFor();
  assert.equal(await changes.count(), 0);
  await panel.getByRole("button", { name: "Clear baseline" }).click();
  assert.equal(await baseline.isDisabled(), true);
  registry.rows = previous;
  await refresh.click();
  await panel.getByText("10 of 10 endpoints").waitFor();
  assert.equal(await baseline.isDisabled(), false);
}

async function checkKeyboard(panel) {
  await panel.getByLabel("Find computer").fill("asset-11");
  const row = panel.locator(".fleet-row");
  assert.equal(await row.count(), 1);
  const summary = row.locator("summary");
  await summary.focus();
  await summary.press("Space");
  const evidence = row.getByRole("link");
  await evidence.waitFor();
  assert.equal(await evidence.getAttribute("href"), "#evidence?asset=asset-11");
  await summary.press("Enter");
  assert.equal(await evidence.isVisible(), false);
  await panel.getByRole("button", { name: "Reset" }).click();
}

async function main() {
  const browser = await chromium.launch({
    channel: process.env.CBB_TEST_BROWSER || "msedge",
    headless: true,
  });
  try {
    const page = await browser.newPage({
      viewport: { width: 1366, height: 900 },
      acceptDownloads: true,
    });
    const { registry, panel, errors, unexpected } = await setup(page);
    await checkFilters(panel);
    await checkExport(page, panel);
    await checkRefresh(page, panel, registry);
    await checkAllPages(page, panel);
    await checkMembership(page, panel, registry);
    await checkKeyboard(panel);
    await page.setViewportSize({ width: 390, height: 844 });
    await panel.getByLabel("Find computer").fill("Finance");
    await panel.getByText("1 of 10 endpoints").waitFor();
    assert.ok(
      await panel.evaluate((node) => node.scrollWidth <= node.clientWidth + 1),
      "Health panel overflows at mobile width",
    );
    assert.deepEqual(errors, []);
    assert.deepEqual(unexpected, []);
    console.log("Collector health browser checks passed");
  } finally {
    await browser.close();
  }
}
main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
