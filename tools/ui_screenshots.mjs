// Drive the real frontend in headless Chromium: check every page renders, fire every catalog
// attack from the Attack Simulator UI, and save 2x screenshots (light and dark) for the report.
//
//   node tools/ui_screenshots.mjs [--url http://localhost:5173] [--out docs/report_assets/screenshots]
//
// Uses playwright-core and the Chromium build already in frontend/node_modules (no download).
// Nothing is mocked: the page talks to whatever backend it was built against.
import { createRequire } from "node:module"
import { execSync } from "node:child_process"
import { mkdirSync, writeFileSync } from "node:fs"
import path from "node:path"

const require = createRequire(path.resolve("frontend/package.json"))
const { chromium } = require("playwright-core")

const arg = (k, d) => {
  const i = process.argv.indexOf(k)
  return i > 0 ? process.argv[i + 1] : d
}
const BASE = arg("--url", "http://localhost:5173")
const OUT = arg("--out", "docs/report_assets/screenshots")
const API = arg("--api", "http://127.0.0.1:8002")
mkdirSync(OUT, { recursive: true })

const PAGES = [
  ["dashboard", "/", "Requests Inspected"],
  ["attack_simulator", "/simulate", "Fire Attack"],
  ["live_traffic", "/live", "Live Traffic"],
  ["audit_log", "/audit", "Audit Log"],
  ["settings", "/settings", "Layer 4"],
]

const log = []
const say = (s) => {
  console.log(s)
  log.push(s)
}

// Use an already-installed Playwright Chromium (newest build on disk) rather than downloading the
// exact build this playwright-core version expects. Override with --chrome <path>.
import { existsSync, readdirSync } from "node:fs"
function installedChromium() {
  const root = path.join(process.env.LOCALAPPDATA ?? "", "ms-playwright")
  if (!existsSync(root)) return undefined
  const builds = readdirSync(root).filter((d) => /^chromium-\d+$/.test(d)).sort().reverse()
  for (const b of builds) {
    const exe = path.join(root, b, "chrome-win64", "chrome.exe")
    if (existsSync(exe)) return exe
  }
  return undefined
}
const executablePath = arg("--chrome", installedChromium())
const browser = await chromium.launch({ executablePath })

// Thermal pacing: before each attack, wait until the CPU is below COOL_C (eval/thermal.py reads it).
const COOL_C = Number(arg("--cool", "80"))
function cpuTemp() {
  try {
    return Number(execSync('python -c "from eval.thermal import temperature; print(temperature() or 0)"').toString())
  } catch {
    return 0
  }
}
async function waitCool() {
  for (let t = cpuTemp(); t >= COOL_C; t = cpuTemp()) {
    say(`  cooling: CPU ${t.toFixed(0)} C >= ${COOL_C} C, waiting 20 s`)
    await new Promise((r) => setTimeout(r, 20_000))
  }
}
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 })
const page = await ctx.newPage()
const consoleErrors = []
page.on("console", (m) => m.type() === "error" && consoleErrors.push(m.text()))

async function setTheme(theme) {
  const isDark = await page.evaluate(() => document.documentElement.classList.contains("dark"))
  if ((theme === "dark") !== isDark) await page.getByTestId("theme-toggle").click()
  await page.waitForTimeout(400)
}

// 1. Every page renders with live content.
for (const [name, route, text] of PAGES) {
  await page.goto(BASE + route, { waitUntil: "networkidle" })
  await page.getByText(text, { exact: false }).first().waitFor({ timeout: 30_000 })
  say(`render ok: ${route} (found "${text}")`)
}

// 2. Fire every catalog attack from the simulator UI.
const attacks = await (await fetch(`${API}/api/attacks`)).json()
await page.goto(BASE + "/simulate", { waitUntil: "networkidle" })
await setTheme("light")
const results = {}
// --skip id1,id2: attacks already fired from the UI in an earlier, interrupted run.
const SKIP = new Set((arg("--skip", "") || "").split(",").filter(Boolean))
for (const a of attacks) {
  if (SKIP.has(a.id)) {
    say(`skipped ${a.id} (fired in an earlier run)`)
    continue
  }
  await waitCool()
  const t0 = Date.now()
  await page.getByTestId(`fire-${a.id}`).click()
  if (a.mode === "flood") {
    await page.locator('[data-flood-done="true"]').waitFor({ timeout: 20 * 60_000 })
    const verdicts = await page.$$eval('[data-testid^="flood-call-"]', (els) => els.map((e) => e.dataset.verdict))
    const blocked = verdicts.filter((v) => v === "BLOCK").length
    const errs = verdicts.filter((v) => v === "ERROR").length
    results[a.id] = `${blocked}/${verdicts.length} BLOCK, ${verdicts.filter((v) => v === "ALLOW").length} ALLOW, ${errs} ERROR`
    const failedText = await page.getByText("Flood request failed").count()
    if (failedText) say(`  flood request FAILED: ${await page.getByText("Flood request failed").first().innerText()}`)
    // Show the trace of the first call Layer 6 refused, else the first blocked call.
    const summary = await page.getByTestId("flood-summary").innerText()
    const m = summary.match(/first at call (\d+)/)
    const pick = m ? Number(m[1]) : verdicts.indexOf("BLOCK") + 1
    await page.getByTestId(`flood-call-${pick}`).click()
    await page.getByTestId("flood-selected-trace").getByText("Layer 6").first().waitFor({ timeout: 30_000 })
    for (const theme of ["light", "dark"]) {
      await setTheme(theme)
      await page.screenshot({ path: `${OUT}/attack_simulator_denial_of_wallet_${theme}.png`, fullPage: true })
    }
    await setTheme("light")
  } else {
    // A session attack pauses between calls with the button idle and an ALLOW banner on screen,
    // so wait for a BLOCK banner; only if none comes within the attack's budget read what is shown.
    const budget = (a.steps ?? 1) * 120_000
    try {
      await page.locator('[data-verdict="BLOCK"]').waitFor({ timeout: budget })
      results[a.id] = "BLOCK"
    } catch {
      await page.getByTestId(`fire-${a.id}`).filter({ hasText: "Fire Attack" }).waitFor({ timeout: 60_000 })
      results[a.id] = await page.locator("[data-verdict]").first().getAttribute("data-verdict")
    }
    await page.getByTestId(`fire-${a.id}`).filter({ hasText: "Fire Attack" }).waitFor({ timeout: 120_000 })
  }
  say(`fired ${a.id} (${a.mode}): ${results[a.id]} in ${((Date.now() - t0) / 1000).toFixed(1)} s`)
}

// 3. Screenshots of every page in both themes, after the attacks so the data is real.
for (const theme of ["light", "dark"]) {
  for (const [name, route, text] of PAGES) {
    if (name === "attack_simulator") continue // taken above with the flood on screen
    // Client-side navigation: a reload would empty the in-memory Live Traffic feed.
    await page.locator(`aside a[href="${route}"]`).first().click()
    await page.getByText(text, { exact: false }).first().waitFor({ timeout: 30_000 })
    await setTheme(theme)
    await page.waitForTimeout(1200) // let the dashboard count-up finish
    await page.screenshot({ path: `${OUT}/${name}_${theme}.png`, fullPage: true })
    say(`screenshot ${name}_${theme}.png`)
  }
}

say(`console errors: ${consoleErrors.length}`)
for (const e of consoleErrors.slice(0, 20)) say(`  ${e}`)
writeFileSync(`${OUT}/ui_run_log.txt`, log.join("\n") + "\n")
await browser.close()
const leaked = Object.entries(results).filter(([id, v]) => (id === "denial_of_wallet" ? false : v !== "BLOCK"))
process.exit(leaked.length ? 1 : 0)
