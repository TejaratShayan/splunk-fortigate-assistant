// Regenerates docs/screenshots from a running demo instance (SPLUNK_MODE=demo).
// Usage: node scripts/screenshots.mjs http://127.0.0.1:8000
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";

const base = process.argv[2] ?? "http://127.0.0.1:8000";
const out = new URL("../docs/screenshots/", import.meta.url).pathname;
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();

async function shot(name, { query, width = 1440, height = 1000, scheme = "dark", run = true, after } = {}) {
  const page = await browser.newPage({ viewport: { width, height }, colorScheme: scheme, deviceScaleFactor: 2 });
  await page.goto(`${base}/?${query ?? ""}`);
  await page.waitForSelector("text=Find policies and access");
  if (run) {
    await page.getByRole("button", { name: "Search" }).click();
    await page.waitForSelector("[aria-label='FortiGate traffic results']");
  }
  if (after) await after(page);
  await page.screenshot({ path: `${out}${name}.png`, fullPage: true });
  await page.close();
  console.log("saved", name);
}

await shot("usage", { query: "destination_ip=198.51.100.20&period=day&view=usage" });
await shot("summary", { query: "destination_ip=198.51.100.20&period=day&view=policies" });
await shot("drilldown", {
  query: "destination_ip=198.51.100.20&period=day&view=usage",
  after: async page => {
    await page.getByRole("button", { name: "Show events for row 1" }).click();
    await page.waitForSelector("text=Observed traffic · Individual events");
  },
});
await shot("light", { query: "policy_id=0&period=day&view=actions", scheme: "light" });
await shot("mobile", { query: "destination_ip=198.51.100.20&period=day&view=usage", width: 390, height: 844 });
await browser.close();
