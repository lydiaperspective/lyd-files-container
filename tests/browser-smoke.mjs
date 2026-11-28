import { chromium } from "playwright";

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage();
const errors = [];
page.on("pageerror", error => errors.push(error.message));

try {
  await page.goto("http://127.0.0.1:8080", { waitUntil: "domcontentloaded" });
  await page.locator('input[name="username"]').fill("browseradmin");
  await page.locator('input[name="password"]').fill("browser-test-password-123");
  await page.locator("#authSubmit").click();
  await page.locator("#browser").waitFor({ state: "visible" });

  page.once("dialog", dialog => dialog.accept("browser-check"));
  await page.locator("#folderBtn").click();
  await page.getByRole("button", { name: "browser-check" }).waitFor();

  await page.locator("#fileInput").setInputFiles({
    name: "sample.json",
    mimeType: "application/json",
    buffer: Buffer.from('{"hello":"world"}')
  });
  await page.getByRole("button", { name: "sample.json" }).waitFor();

  await page.getByRole("button", { name: "sample.json" }).click();
  await page.locator("#modal").waitFor({ state: "visible" });
  await page.locator("#formatJson").click();
  await page.locator("#saveEdit").click();
  await page.getByText("Saved", { exact: true }).waitFor();

  await page.locator("#closeModal").click();
  await page.locator("#searchInput").fill("sample");
  await page.getByRole("button", { name: "sample.json" }).waitFor();
  if (errors.length) throw new Error(errors.join("\n"));
  console.log("Browser smoke test passed: setup, folder creation, upload, JSON editor, save, search.");
} finally {
  await browser.close();
}
