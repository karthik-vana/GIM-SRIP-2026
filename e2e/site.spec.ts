import { test, expect } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { verifyProof } from "../src/audit.ts";
import { readFileSync } from "node:fs";
test("navigation, controlled motion, keyboard and layout", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("./");
  await page.getByRole("button", { name: "Play orbital animation" }).click();
  await page.getByRole("button", { name: "Pause orbital animation" }).click();
  if (await page.locator("#menu").isVisible()) {
    await page.locator("#menu").click();
    await expect(page.locator("nav")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.locator("nav")).toBeHidden();
  }
  await page.locator("#steps a").last().click();
  await expect(page.locator("#phase")).toHaveText("Closure and audit");
  await page.locator("#next").focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#phase")).toHaveText("Agent registration");
  await page.locator("#outcomes button").first().click();
  await expect(page.locator("#decisions .number").nth(1)).toHaveText("0 / 288");
  await page.getByRole("button", { name: "Throughput" }).click();
  await expect(page.locator("#plot .bar")).toHaveCount(4);
  for (const width of [320, 375, 430, 768, 820, 1024, 1280, 1536, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(width);
    const box = await page.locator(".tag.b").boundingBox();
    expect(box!.x + box!.width).toBeLessThanOrEqual(width);
  }
  expect(errors).toEqual([]);
});
test("all live scenarios, signed export, PDF and evidence", async ({
  page,
}) => {
  await page.goto("./");
  await page.locator("#try").click();
  await expect(page.locator("#scenario")).toHaveValue("revoke");
  for (const [scenario, outcome] of [
    ["read", "Delivered"],
    ["write", "Capability denied"],
    ["revoke", "Credential revoked"],
  ]) {
    await page.locator("#scenario").selectOption(scenario);
    await page.locator("#run").click();
    await expect(page.locator("#state")).toHaveText(outcome);
    await expect(page.locator("#log li:last-child")).toContainText("Verified");
    const downloading = page.waitForEvent("download");
    await page.locator("#export").click();
    const proof = JSON.parse(
      readFileSync(await (await downloading).path(), "utf8"),
    );
    expect(await verifyProof(proof, proof.publicKey, proof.head)).toBe(true);
    expect(proof.rows.at(-1)[4]).toBe(outcome);
  }
  const paperDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download PDF" }).click();
  const paper = readFileSync(await (await paperDownload).path());
  expect(paper.subarray(0, 5).toString()).toBe("%PDF-");
  expect(paper.equals(readFileSync("public/BSAAP.pdf"))).toBe(true);
  const summary = await page.evaluate(async () =>
    (await fetch("./evidence/summary.json")).json(),
  );
  expect(summary.times.total.n).toBe(300);
});
test("WCAG A and AA automated scan with results visible", async ({ page }) => {
  await page.goto("./");
  await page.locator("#run").click();
  await expect(page.locator("#state")).toHaveText("Delivered");
  await page.locator("#receipt summary").click();
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(
    results.violations.map((v) => [
      v.id,
      v.nodes.slice(0, 4).map((n) => [n.target, n.failureSummary]),
    ]),
  ).toEqual([]);
});
