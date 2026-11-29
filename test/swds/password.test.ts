import assert from "node:assert/strict";
import { scryptSync } from "node:crypto";
import { describe, it } from "node:test";

import {
  hashPassword,
  passwordHashNeedsUpgrade,
  verifyPassword,
} from "../../src/swds/password.js";

void describe("password hashing", () => {
  void it("accepts the password that created the scrypt hash", async () => {
    const encoded = await hashPassword("correct horse battery staple");
    assert.equal(
      await verifyPassword("correct horse battery staple", encoded),
      true,
    );
  });

  void it("rejects another password after doing the same derivation", async () => {
    const encoded = await hashPassword("correct horse battery staple");
    assert.equal(await verifyPassword("wrong password", encoded), false);
  });

  void it("uses a fresh salt for every hash", async () => {
    const first = await hashPassword("same password");
    const second = await hashPassword("same password");
    assert.notEqual(first, second);
  });

  void it("accepts the bounded legacy profile and marks it for upgrade", async () => {
    const salt = Buffer.alloc(16, 7);
    const hash = scryptSync("legacy password", salt, 64, {
      N: 16_384,
      r: 8,
      p: 1,
      maxmem: 32 * 1024 * 1024,
    });
    const encoded = [
      "scrypt-v1",
      "N=16384",
      "r=8",
      "p=1",
      salt.toString("base64url"),
      hash.toString("base64url"),
    ].join("$");

    assert.equal(await verifyPassword("legacy password", encoded), true);
    assert.equal(passwordHashNeedsUpgrade(encoded), true);
    assert.equal(
      passwordHashNeedsUpgrade(await hashPassword("current")),
      false,
    );
  });

  void it("fails closed for damaged or unsupported hash encodings", async () => {
    for (const encoded of [
      "",
      "scrypt-v2$N=16384$r=8$p=1$c2FsdA$aGFzaA",
      "scrypt-v1$N=1$r=8$p=1$c2FsdA$aGFzaA",
      "scrypt-v1$N=16384$r=8$p=1$not-base64!$not-base64!",
    ]) {
      assert.equal(await verifyPassword("password", encoded), false);
    }
  });
});
