import assert from "node:assert/strict";
import { it } from "node:test";
import AxeBuilder from "@axe-core/playwright";
import { chromium, type Page } from "playwright";

import { LAB_ACCOUNT_EMAIL } from "../../src/swds/config.js";
import {
  closeServer,
  createRelayFixture,
  listen,
  requireAddress,
} from "../relay/relay-fixture.js";
import { TEST_PASSWORD } from "../swds/auth-fixture.js";

const VIEWPORTS = [320, 390, 768, 1024, 1440] as const;

void it(
  "keeps the presentation pages accessible and usable at the required widths",
  { timeout: 60_000 },
  async () => {
    const fixture = await createRelayFixture({ mode: "webauthn" });
    const swdsServer = await listen(fixture.swds.app);
    const phishingServer = await listen(fixture.publicApp);
    const dashboardServer = await listen(fixture.dashboardApp);
    const browser = await chromium.launch({
      channel: "chrome",
      headless: true,
    });
    const context = await browser.newContext();

    const pages = [
      {
        name: "SWDS login",
        url: `http://127.0.0.1:${requireAddress(swdsServer).port}/`,
      },
      {
        name: "phishing login",
        url: `http://127.0.0.1:${requireAddress(phishingServer).port}/`,
      },
      {
        name: "dashboard",
        url: `http://127.0.0.1:${requireAddress(dashboardServer).port}/`,
      },
    ] as const;

    try {
      for (const entry of pages) {
        const page = await context.newPage();
        try {
          for (const width of VIEWPORTS) {
            await page.setViewportSize({ width, height: 900 });
            await page.goto(entry.url);
            await waitForFonts(page);
            assert.equal(
              await hasHorizontalOverflow(page),
              false,
              `${entry.name} overflows at ${String(width)}px`,
            );
          }

          await page.setViewportSize({ width: 390, height: 844 });
          await page.goto(entry.url);
          await waitForFonts(page);
          assert.deepEqual(
            await undersizedControls(page),
            [],
            `${entry.name} has an interactive target below 44px`,
          );
          await assertVisibleKeyboardFocus(page, entry.name);

          const axe = await new AxeBuilder({ page })
            .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
            .analyze();
          assert.deepEqual(
            axe.violations.map((violation) => ({
              id: violation.id,
              targets: violation.nodes.flatMap((node) => node.target),
            })),
            [],
            `${entry.name} has axe violations`,
          );

          // A 1440px presentation window at 200% browser zoom exposes a 720px
          // CSS viewport and must reflow through the same media queries.
          await page.setViewportSize({ width: 720, height: 900 });
          await page.goto(entry.url);
          await waitForFonts(page);
          assert.equal(
            await hasHorizontalOverflow(page),
            false,
            `${entry.name} overflows at 200% zoom`,
          );
        } finally {
          await page.close();
        }
      }

      const dashboard = await context.newPage();
      try {
        await dashboard.route("**/lab/session/read-plan", (route) =>
          route.fulfill({
            status: 401,
            contentType: "application/json",
            body: JSON.stringify({ error: "session_required" }),
          }),
        );
        await dashboard.goto(pages[2].url);
        assert.equal(await dashboard.locator("#event-list > li").count(), 6);
        const started = await fixture.relayService.start(
          fixture.relayService.runContext.runId,
          LAB_ACCOUNT_EMAIL,
          TEST_PASSWORD,
        );
        assert.equal(started.factor, "webauthn");
        await fixture.relayService.markWebAuthnBlocked(
          fixture.relayService.runContext.runId,
          started.attemptId,
        );
        await dashboard
          .getByText("Zugriff mit 401 abgewiesen", { exact: false })
          .waitFor();
        assert.equal(
          await dashboard
            .locator('[data-state="session_denied"]')
            .getAttribute("data-result"),
          "blocked",
        );
        assert.equal(
          await dashboard
            .locator('[data-state="resource_blocked"]')
            .getAttribute("aria-current"),
          "step",
        );
      } finally {
        await dashboard.close();
      }
    } finally {
      await context.close();
      await browser.close();
      await Promise.all([
        closeServer(swdsServer),
        closeServer(phishingServer),
        closeServer(dashboardServer),
      ]);
      await fixture.close();
    }
  },
);

function waitForFonts(page: Page): Promise<void> {
  return page.evaluate(() => document.fonts.ready.then(() => undefined));
}

function hasHorizontalOverflow(page: Page): Promise<boolean> {
  return page.evaluate(
    () =>
      document.documentElement.scrollWidth >
      document.documentElement.clientWidth + 1,
  );
}

function undersizedControls(
  page: Page,
): Promise<Array<{ element: string; width: number; height: number }>> {
  return page.locator("a[href], button, input").evaluateAll((elements) =>
    elements.flatMap((element) => {
      const htmlElement = element as HTMLElement;
      const rect = htmlElement.getBoundingClientRect();
      if (
        htmlElement.hidden ||
        getComputedStyle(htmlElement).display === "none" ||
        rect.width === 0 ||
        rect.height === 0
      )
        return [];
      if (rect.width >= 44 && rect.height >= 44) return [];
      return [
        {
          element: htmlElement.outerHTML.slice(0, 120),
          width: rect.width,
          height: rect.height,
        },
      ];
    }),
  );
}

async function assertVisibleKeyboardFocus(
  page: Page,
  name: string,
): Promise<void> {
  await page.locator("body").click({ position: { x: 1, y: 1 } });
  await page.keyboard.press("Tab");
  const focus = await page.evaluate(() => {
    const element = document.activeElement;
    if (!(element instanceof HTMLElement)) return null;
    const style = getComputedStyle(element);
    return {
      tag: element.tagName,
      boxShadow: style.boxShadow,
      outlineStyle: style.outlineStyle,
      outlineWidth: style.outlineWidth,
    };
  });
  assert.notEqual(focus, null, `${name} has no keyboard focus target`);
  assert.equal(
    focus!.boxShadow !== "none" ||
      (focus!.outlineStyle !== "none" && focus!.outlineWidth !== "0px"),
    true,
    `${name} does not show keyboard focus`,
  );
}
