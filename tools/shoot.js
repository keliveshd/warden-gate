// Screenshot the console with synthetic data. Run with:
//   node tools/shoot.js
const { chromium } = require("playwright");

const BASE = process.env.SHOT_BASE || "http://127.0.0.1:3410";
const OUT = process.env.SHOT_OUT || "docs/images";

(async () => {
  const browser = await chromium.launch({ channel: "msedge" });
  const ctx = await browser.newContext({
    httpCredentials: { username: "owner", password: "demo-pass" },
    viewport: { width: 1180, height: 820 },
    deviceScaleFactor: 2,
    locale: "zh-CN",
    colorScheme: "dark",
  });
  const page = await ctx.newPage();

  await page.goto(`${BASE}/ui`, { waitUntil: "networkidle" });
  await page.screenshot({ path: `${OUT}/console.png`, fullPage: true });

  await page.goto(`${BASE}/ui/devices`, { waitUntil: "networkidle" });
  // The device page is taller than the viewport; full page keeps every row.
  await page.screenshot({ path: `${OUT}/devices.png`, fullPage: true });

  const phone = await browser.newContext({
    viewport: { width: 390, height: 780 },
    deviceScaleFactor: 3,
    locale: "zh-CN",
    colorScheme: "dark",
    isMobile: true,
    hasTouch: true,
  });
  const p2 = await phone.newPage();
  await p2.goto(`${BASE}/approve?id=8f3c1a2b9d4e&mode=ask`, { waitUntil: "networkidle" });
  // Element shot so the phone image is the card, not 2000px of empty page.
  await p2.locator("main").screenshot({ path: `${OUT}/approve.png` });

  await browser.close();
  console.log("screenshots written to", OUT);
})();
