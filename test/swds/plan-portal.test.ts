import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { describe, it } from "node:test";
import request from "supertest";

import { SWDS_ORIGIN } from "../../src/swds/config.js";
import type { DemoPlan } from "../../src/swds/demo-plan.js";
import {
  beginPasswordLogin,
  createAuthFixture,
  currentTotp,
  readFlowId,
  readSessionCookie,
} from "./auth-fixture.js";

void describe("SWDS employee plan portal", () => {
  void it("keeps download and the fixed change behind one valid session", async () => {
    const fixture = createAuthFixture();
    try {
      const page = await request(fixture.app).get("/");
      assert.equal(page.status, 200);
      assert.match(page.text, /Projekt Morgenstern/);
      assert.match(page.text, /Generalplan Deck 3/);

      const unauthenticatedDownload = await request(fixture.app).get(
        "/api/plans/demo/download",
      );
      assert.equal(unauthenticatedDownload.status, 401);
      const unauthenticatedChange = await request(fixture.app)
        .post("/api/plans/demo/apply-lab-change")
        .set("Origin", SWDS_ORIGIN)
        .send({});
      assert.equal(unauthenticatedChange.status, 401);

      const cookie = await authenticate(fixture);
      const download = await request(fixture.app)
        .get("/api/plans/demo/download")
        .set("Cookie", cookie);
      assert.equal(download.status, 200);
      assert.match(download.headers["content-type"] ?? "", /^image\/svg\+xml/);
      assert.equal(
        download.headers["content-disposition"],
        'attachment; filename="SWDS-DEMO-4711.svg"',
      );
      const downloadText = Buffer.from(download.body as Uint8Array).toString(
        "utf8",
      );
      assert.match(downloadText, /Wartungsöffnung S-14 620 mm/);
      assert.equal(downloadText.includes("<script"), false);

      const foreignOrigin = await request(fixture.app)
        .post("/api/plans/demo/apply-lab-change")
        .set("Origin", "https://example.test")
        .set("Cookie", cookie)
        .send({});
      assert.equal(foreignOrigin.status, 400);
      const freeFormChange = await request(fixture.app)
        .post("/api/plans/demo/apply-lab-change")
        .set("Origin", SWDS_ORIGIN)
        .set("Cookie", cookie)
        .send({ value: "arbitrary" });
      assert.equal(freeFormChange.status, 400);

      const changed = await request(fixture.app)
        .post("/api/plans/demo/apply-lab-change")
        .set("Origin", SWDS_ORIGIN)
        .set("Cookie", cookie)
        .send({});
      assert.equal(changed.status, 200);
      const changedBody = changed.body as unknown as DemoPlan;
      assert.equal(changedBody.changed, true);
      assert.deepEqual(
        changedBody.sections.find((section) => section.code === "S-14"),
        {
          code: "S-14",
          label: "Wartungsöffnung Pumpenraum",
          value: "820 mm",
          changed: true,
        },
      );

      const repeated = await request(fixture.app)
        .post("/api/plans/demo/apply-lab-change")
        .set("Origin", SWDS_ORIGIN)
        .set("Cookie", cookie)
        .send({});
      assert.equal(repeated.status, 200);
      assert.deepEqual(repeated.body as unknown, changed.body as unknown);
    } finally {
      fixture.close();
    }
  });

  void it("returns the fictional plan to its baseline on presentation reset", async () => {
    const fixture = createAuthFixture();
    try {
      const oldCookie = await authenticate(fixture);
      const changed = await request(fixture.app)
        .post("/api/plans/demo/apply-lab-change")
        .set("Origin", SWDS_ORIGIN)
        .set("Cookie", oldCookie)
        .send({});
      assert.equal((changed.body as unknown as DemoPlan).changed, true);

      await fixture.authCoordinator.resetAuthentication(randomUUID(), "totp");
      const oldSession = await request(fixture.app)
        .get("/api/plans/demo")
        .set("Cookie", oldCookie);
      assert.equal(oldSession.status, 401);

      fixture.clock.advance(30_000);
      const newCookie = await authenticate(fixture);
      const baseline = await request(fixture.app)
        .get("/api/plans/demo")
        .set("Cookie", newCookie);
      assert.equal(baseline.status, 200);
      const baselineBody = baseline.body as unknown as DemoPlan;
      assert.equal(baselineBody.changed, false);
      assert.equal(
        baselineBody.sections.find((section) => section.code === "S-14")?.value,
        "620 mm",
      );
    } finally {
      fixture.close();
    }
  });
});

async function authenticate(
  fixture: ReturnType<typeof createAuthFixture>,
): Promise<string> {
  const password = await beginPasswordLogin(fixture);
  const totp = await request(fixture.app)
    .post("/api/auth/totp")
    .set("Origin", SWDS_ORIGIN)
    .send({ flowId: readFlowId(password), code: currentTotp(fixture) });
  assert.equal(totp.status, 200);
  return readSessionCookie(totp);
}
