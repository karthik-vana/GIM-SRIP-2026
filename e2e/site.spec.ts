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
  await page.getByText("Download raw measurements").click();
  await page.locator("#sensitivity summary").click();
  for (const width of [320, 375, 430, 768, 820, 1024, 1280, 1536, 1920]) {
    await page.setViewportSize({ width, height: 900 });
    expect(
      await page.evaluate(() => document.documentElement.scrollWidth),
    ).toBeLessThanOrEqual(width);
    const data = await page
      .locator("#downloads")
      .evaluate((e) => e.scrollWidth <= e.clientWidth);
    expect(data).toBe(true);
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
    ["pending", "Credential revoked"],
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
  const sourceDownload = page.waitForEvent("download");
  await page.getByRole("link", { name: "LaTeX source" }).click();
  expect(
    readFileSync(await (await sourceDownload).path()).equals(
      readFileSync("public/BSAAP-LaTeX.zip"),
    ),
  ).toBe(true);
  const summary = await page.evaluate(async () =>
    (await fetch("./evidence/summary.json")).json(),
  );
  expect(summary.times.total.n).toBe(300);
});
test("saved journal is checked against pins from this run only", async ({
  page,
}) => {
  await page.goto("./#demo");
  await page.locator("#run").click();
  const event = page.waitForEvent("download");
  await page.locator("#export").click();
  const buffer = readFileSync(await (await event).path());
  const select = async (content: Buffer) =>
    page.locator("#saved").setInputFiles({
      name: "audit.json",
      mimeType: "application/json",
      buffer: content,
    });
  const verdict = page.locator("#verdict");
  await page.locator("#review summary").click();
  await select(buffer);
  await expect(verdict).toContainText("Verified.");
  const changed = JSON.parse(buffer.toString());
  changed.rows[0][4] = "invalid";
  await select(Buffer.from(JSON.stringify(changed)));
  await expect(verdict).toContainText("Could not verify");
  await select(Buffer.alloc(32769));
  await expect(verdict).toContainText("32 KiB");
  await select(Buffer.from("invalid JSON"));
  await expect(verdict).toContainText("Could not verify");
  await page.locator("#run").click();
  await page.locator("#review summary").click();
  await expect(verdict).toBeEmpty();
  await select(buffer);
  await expect(verdict).toContainText("Could not verify");
});
test("both status runs, all delay filters and downloadable observations", async ({
  page,
}) => {
  await page.goto("./#propagation");
  const recorded = JSON.parse(
    readFileSync("public/evidence/propagation-summary.json", "utf8"),
  );
  for (const [i, run] of recorded.entries()) {
    await page.locator("#sample").selectOption({ index: i });
    for (const [j, row] of [run.total, ...run.conditions].entries()) {
      const button = page.locator("#delays button").nth(j);
      await button.click();
      await expect(button).toHaveAttribute("aria-pressed", "true");
      for (const key of ["late", "withheld"]) {
        await expect(page.locator("#" + key + " .number")).toHaveText(
          [row.cached, row.bounded].map(
            (policy) => policy[key] + " / " + policy.attempts,
          ),
        );
      }
    }
  }
  await page.locator("#sensitivity summary").click();
  const followup = JSON.parse(
    readFileSync("public/evidence/age/summary.json", "utf8"),
  );
  const [a, b] = followup.map(
    (run: { cells: number[][] }) => run.cells.at(-1)!,
  );
  expect(a[1] - a[0]).toBe(b[1] - b[0]);
  await expect(page.locator("#followup")).toContainText(
    `let through ${a[1] - a[0]} more of the 320 requests from revoked senders in each run`,
  );
  await expect(page.locator("#followup")).toContainText(
    `withheld ${a[2] - a[3]} fewer in the first run and ${b[2] - b[3]} fewer in the second`,
  );
  await expect(page.locator("#followup a")).toHaveAttribute(
    "href",
    "./BSAAP.pdf#page=12",
  );
  const input = page.locator("#cutoff");
  for (const [index, data] of recorded.entries()) {
    await page.locator("#sample").selectOption({ index });
    await input.press("Home");
    for (const state of data.replay) {
      await expect(page.locator("#limit")).toHaveText(state.limit + " ms");
      await expect(page.locator("#replayed .number")).toHaveText([
        state.late + " / 240",
        state.withheld + " / 240",
      ]);
      await input.press("ArrowRight");
    }
  }
  await page.getByText("Download raw measurements").click();
  const links = page.locator("#downloads a");
  await expect(links).toHaveCount(17);
  for (const link of await links.all()) {
    const file = await link.textContent();
    await expect(link).toHaveAttribute("href", "./evidence/" + file);
    await expect(link).toHaveAttribute("download", file!.replace("/", "-"));
    const actual = await link.evaluate(async (a) => {
      const response = await fetch((a as HTMLAnchorElement).href);
      if (!response.ok) throw Error("Evidence unavailable");
      return response.text();
    });
    expect(actual === readFileSync("public/evidence/" + file, "utf8")).toBe(
      true,
    );
  }
  const data = page.waitForEvent("download");
  await page.getByRole("link", { name: "Download all data" }).click();
  expect(
    readFileSync(await (await data).path()).equals(
      readFileSync("public/BSAAP-data.zip"),
    ),
  ).toBe(true);
});
test("WCAG A and AA automated scan with results visible", async ({ page }) => {
  await page.goto("./");
  await page.locator("#run").click();
  await expect(page.locator("#state")).toHaveText("Delivered");
  await page.locator("#receipt summary").first().click();
  await page.locator("#review summary").click();
  await page.locator("#sensitivity summary").click();
  await page.getByText("Download raw measurements").click();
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
