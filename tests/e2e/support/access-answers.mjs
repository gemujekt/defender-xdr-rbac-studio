// Reads the answers from the page the way a person sees them and compares them
// with the independent reference. Returns the number of comparisons and every
// difference in plain words.
import { withRecomputedTenantSnapshotContentHash } from "../../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { buildTenant, changeTenant, expectedChanges, expectedHolders, expectedScopes, exportTenant, losesObjects } from "./access-oracle.mjs";

const ACTIVE = new Set(["confirmed", "possible"]);

export async function importTenant(page, snapshot) {
  await page.evaluate(() => { location.hash = "#/io"; });
  await page.getByRole("heading", { level: 1, name: "Data import and output" }).waitFor();
  await page.locator("#refreshInput").setInputFiles({ name: "reference.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(withRecomputedTenantSnapshotContentHash(snapshot))) });
  const confirm = page.getByRole("dialog").getByRole("button", { name: "Update data state" });
  await confirm.click();
  await page.locator("#modal:not(.open)").waitFor({ state: "attached" });
  await page.locator("#toastRegion").getByText("Data state updated").first().waitFor();
  await page.evaluate(() => document.querySelectorAll("#toastRegion button").forEach(button => button.click()));
}

async function readPages(page, selector, next, readRow) {
  const rows = [];
  for (;;) {
    rows.push(...await page.locator(selector).evaluateAll(readRow));
    if (!await next.count() || await next.isDisabled()) return rows;
    await next.click();
  }
}

export async function compareHolders(page, expected, stage) {
  const problems = []; let comparisons = 0;
  const check = (condition, text) => { comparisons += 1; if (!condition) problems.push(`${stage} · ${text}`); };
  for (const [kind, answers] of Object.entries(expected)) for (const [subject, people] of answers) {
    await page.evaluate(hash => { location.hash = hash; }, `#/access/${kind}/${subject}`);
    await page.locator(".effective-identity-meta code", { hasText: new RegExp(`^\\s*${subject.replaceAll(".", "\\.")}\\s*$`, "u") }).waitFor();
    const shown = new Map(await readPages(page, "#accessHolderResults > li", page.getByRole("button", { name: "Next identities" }), rows => rows.map(row => [row.querySelector(".access-holder-name").textContent.trim(), row.dataset.status])));
    for (const name of new Set([...people.keys(), ...shown.keys()])) check(shown.get(name) === people.get(name), `${kind} ${subject} · ${name}: shown ${shown.get(name)}, expected ${people.get(name)}`);
    const numbers = await page.locator(".effective-summary-item strong").evaluateAll(items => items.slice(0, 3).map(item => Number(item.textContent.replaceAll(",", ""))));
    const count = test => [...people.values()].filter(test).length;
    check(String(numbers) === String([count(status => ACTIVE.has(status)), count(status => status === "indeterminate"), count(status => status === "inactive")]), `${kind} ${subject}: numbers ${numbers}`);
  }
  return { comparisons, problems };
}

// The numbers of permissions and scopes of a person. The permissions follow from
// the expected answers to “Who can do this?” for every permission.
export async function compareNumbers(page, expected, scopes, stage) {
  const empty = () => ({ active: 0, indeterminate: 0, inactive: 0, "not-applicable": 0 }), kind = status => ACTIVE.has(status) ? "active" : status;
  const problems = [], wanted = new Map([...scopes.keys()].map(name => [name, { permissions: empty(), scopes: empty() }]));
  for (const answers of expected.permission.values()) for (const [name, status] of answers) wanted.get(name).permissions[kind(status)] += 1;
  for (const [name, found] of scopes) for (const status of found.values()) wanted.get(name).scopes[kind(status)] += 1;
  await page.evaluate(() => { location.hash = "#/access"; });
  await page.locator("#effectivePrincipalResults").waitFor();
  // The list keeps its page between two visits.
  const previous = page.getByRole("button", { name: "Previous assignment targets" });
  while (await previous.count() && await previous.isEnabled()) await previous.click();
  const shown = new Map(), next = page.getByRole("button", { name: "Next assignment targets" });
  for (;;) {
    for (const [name, counts] of await page.evaluate(async names => {
      const rows = [], ids = [...document.querySelectorAll("[data-effective-principal]")].map(item => item.dataset.effectivePrincipal);
      for (const id of ids) {
        document.querySelector(`[data-effective-principal="${id}"]`).click();
        for (let wait = 0; wait < 200 && document.querySelector("#effectivePrincipalResults [aria-selected=true]")?.dataset.effectivePrincipal !== id; wait += 1) await new Promise(resolve => setTimeout(resolve, 10));
        const name = document.querySelector("#effectiveAccessResultTitle").textContent;
        const read = selector => {
          const tile = document.querySelector(selector), more = label => Number((tile.textContent.match(new RegExp(`\\+([\\d,]+) ${label}`, "u"))?.[1] || "0").replaceAll(",", ""));
          return { active: Number(tile.querySelector("strong").textContent.replaceAll(",", "")), indeterminate: more("undetermined"), inactive: more("not active now"), "not-applicable": more("without a matching data source") };
        };
        if (names.includes(name)) rows.push([name, { permissions: read("[data-permission-count]"), scopes: read("[data-scope-count]") }]);
      }
      return rows;
    }, [...scopes.keys()])) shown.set(name, counts);
    if (!await next.count() || await next.isDisabled()) break;
    await next.click();
  }
  // An export contains only people who are referenced by an assignment or an assigned group.
  const none = JSON.stringify({ permissions: empty(), scopes: empty() });
  for (const [name, counts] of wanted) if ((JSON.stringify(shown.get(name)) ?? none) !== JSON.stringify(counts)) problems.push(`${stage} · numbers · ${name}: shown ${JSON.stringify(shown.get(name))}, expected ${JSON.stringify(counts)}`);
  return { comparisons: shown.size, problems };
}

export async function compareChanges(page, expected) {
  const problems = []; let comparisons = 0;
  await page.evaluate(() => { location.hash = "#/io"; });
  await page.locator("#ioCurrentData [data-compare-version]").click();
  await page.locator("#change-people-status").waitFor();
  const rows = await readPages(page, "#change-people-list > li", page.locator("#change-people-pager").getByRole("button", { name: /Next/u }), items => items.map(item => [
    item.querySelector(".access-holder-name").textContent.trim(),
    [...item.querySelectorAll("[data-change-direction]")].map(entry => [entry.dataset.changeDirection, entry.querySelector(".change-item-line").textContent, [...entry.querySelectorAll(".change-item-line")].map(line => line.textContent).find(text => text.startsWith("Device scopes:")) ?? null])
  ]));
  const shown = new Map(rows.map(([name, entries]) => {
    const kinds = new Map(), devices = new Map();
    for (const [direction, line, deviceText] of entries) {
      const kind = { activated: "gained", deactivated: "lost" }[direction] || direction, entry = kinds.get(kind) || { names: [], more: 0 };
      const text = line.replace(/ \(by access list\)$/u, "").replace(/ \+([\d,]+) more$/u, (_, more) => { entry.more += Number(more.replaceAll(",", "")); return ""; });
      const names = direction.startsWith("device-scope") ? text.split(", ") : [...text.matchAll(/(.+?) \((?:Read|Manage|Read and manage)(?: → [^)]+)?\)(?:, |$)/gu)].map(match => match[1]);
      if (kind === "scope") names.forEach(item => devices.set(item, deviceText));
      entry.names.push(...names);
      kinds.set(kind, entry);
    }
    return [name, Object.assign(kinds, { devices })];
  }));
  for (const name of new Set([...expected.keys(), ...shown.keys()])) for (const kind of new Set([...(expected.get(name)?.keys() || []), ...(shown.get(name)?.keys() || [])])) {
    const wanted = expected.get(name)?.get(kind) || [], seen = shown.get(name)?.get(kind) || { names: [], more: 0 };
    comparisons += 1;
    if (wanted.length !== seen.names.length + seen.more || seen.names.some(item => !wanted.includes(item))) problems.push(`changes · ${name} ${kind}: shown ${seen.names.sort().join(", ")} +${seen.more}, expected ${wanted.join(", ")}`);
  }
  for (const [name, kinds] of shown) for (const [permission, text] of kinds.devices) {
    comparisons += 1;
    const wanted = expected.get(name)?.devices.get(permission);
    if (text !== wanted) problems.push(`device scopes · ${name} ${permission}: shown ${text}, expected ${wanted}`);
  }
  return { comparisons, problems };
}

export async function verifyAnswers(page, seed, options = {}) {
  const before = buildTenant(seed, options), after = changeTenant(before, seed);
  const compareState = async (tenant, expected, stage) => [
    await compareHolders(page, expected, stage),
    await compareNumbers(page, expected, expectedScopes(tenant), stage)
  ];
  await importTenant(page, exportTenant(before, before.baseTime, "11000000-0000-4000-8000-0000000000a1"));
  const first = await compareState(before, expectedHolders(before), "first import");
  await importTenant(page, exportTenant(after, before.baseTime + 3_600_000, "11000000-0000-4000-8000-0000000000b2"));
  const second = await compareState(after, expectedHolders(after, { retained: losesObjects(before, after) }), "second import");
  const results = [...first, ...second, await compareChanges(page, expectedChanges(before, after))];
  return { comparisons: results.map(item => item.comparisons), problems: results.flatMap(item => item.problems) };
}
