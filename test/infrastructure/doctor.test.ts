import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  assertSupportedNodeVersion,
  inspectActiveLabAddress,
  isMissingDnsRecord,
  runDoctorChecks,
} from "../../src/infrastructure/doctor.js";

void describe("lab doctor result handling", () => {
  void it("keeps every failed prerequisite visible", async () => {
    const results = await runDoctorChecks([
      { name: "green", inspect: () => Promise.resolve("ready") },
      {
        name: "red",
        inspect: () => Promise.reject(new Error("missing passkey")),
      },
      { name: "still checked", inspect: () => Promise.resolve("closed") },
    ]);
    assert.deepEqual(results, [
      { name: "green", ok: true, detail: "ready" },
      { name: "red", ok: false, detail: "missing passkey" },
      { name: "still checked", ok: true, detail: "closed" },
    ]);
  });

  void it("accepts only the pinned Node major and minimum minor", () => {
    assert.doesNotThrow(() => assertSupportedNodeVersion("26.10.0"));
    assert.doesNotThrow(() => assertSupportedNodeVersion("26.12.1"));
    assert.throws(() => assertSupportedNodeVersion("26.9.9"), /26\.10/);
    assert.throws(() => assertSupportedNodeVersion("27.0.0"), /26\.10/);
  });

  void it("accepts only explicit negative DNS results", () => {
    assert.equal(
      isMissingDnsRecord(Object.assign(new Error(), { code: "ENODATA" })),
      true,
    );
    assert.equal(
      isMissingDnsRecord(Object.assign(new Error(), { code: "ENOTFOUND" })),
      true,
    );
    assert.equal(
      isMissingDnsRecord(Object.assign(new Error(), { code: "EREFUSED" })),
      true,
    );
    assert.equal(
      isMissingDnsRecord(Object.assign(new Error(), { code: "ETIMEOUT" })),
      false,
    );
    assert.equal(isMissingDnsRecord(new Error("unexpected answer")), false);
  });

  void it("requires the configured private hotspot address to remain assigned", () => {
    const interfaces = {
      en0: [
        {
          address: "172.20.10.2",
          netmask: "255.255.255.240",
          family: "IPv4" as const,
          mac: "00:00:00:00:00:01",
          internal: false,
          cidr: "172.20.10.2/28",
        },
      ],
    };

    assert.equal(
      inspectActiveLabAddress("172.20.10.2", interfaces),
      "172.20.10.2 ist privat und dem Mac aktuell zugewiesen",
    );
    assert.throws(
      () => inspectActiveLabAddress("172.20.10.3", interfaces),
      /not assigned/,
    );
    assert.throws(
      () => inspectActiveLabAddress("8.8.8.8", interfaces),
      /private IPv4/,
    );
  });
});
