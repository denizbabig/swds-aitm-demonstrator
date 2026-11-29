import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { describe, it } from "node:test";

import {
  createPhishingQrSvg,
  PHISHING_ENTRY_URL,
} from "../../src/infrastructure/static-assets.js";

void describe("phishing entry QR code", () => {
  void it("is versioned and contains only the fixed entry URL as payload", async () => {
    assert.equal(PHISHING_ENTRY_URL, "https://swds-login.test/");
    const versioned = await readFile(
      resolve(process.cwd(), "src/browser/static/swds-login-qr.svg"),
      "utf8",
    );
    assert.equal(versioned, await createPhishingQrSvg());
    assert.match(versioned, /^<svg/);
    assert.doesNotMatch(versioned, /password|token|username|swds\.test\//i);
  });
});
