import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import type { NetworkInterfaceInfo } from "node:os";
import { resolve } from "node:path";
import { describe, it } from "node:test";

import {
  createCaddyfile,
  createDnsmasqConfig,
  createLabNetworkConfig,
  isPrivateIpv4,
} from "../../src/infrastructure/network-config.js";

const labIp = "192.168.50.1";
const interfaces: NodeJS.Dict<NetworkInterfaceInfo[]> = {
  en7: [
    {
      address: labIp,
      netmask: "255.255.255.0",
      family: "IPv4",
      mac: "00:00:00:00:00:01",
      internal: false,
      cidr: `${labIp}/24`,
    },
  ],
};

void describe("private hotspot lab network configuration", () => {
  void it("accepts only an assigned private IPv4 address", () => {
    assert.equal(isPrivateIpv4("10.12.0.1"), true);
    assert.equal(isPrivateIpv4("172.16.0.1"), true);
    assert.equal(isPrivateIpv4("172.31.255.254"), true);
    assert.equal(isPrivateIpv4("192.168.50.1"), true);
    assert.equal(isPrivateIpv4("127.0.0.1"), false);
    assert.equal(isPrivateIpv4("172.32.0.1"), false);
    assert.equal(isPrivateIpv4("8.8.8.8"), false);
    assert.equal(isPrivateIpv4("not-an-ip"), false);

    assert.deepEqual(createLabNetworkConfig(labIp, interfaces), {
      version: 1,
      ip: labIp,
      hostnames: ["swds.test", "swds-login.test"],
    });
    assert.throws(
      () => createLabNetworkConfig("192.168.50.2", interfaces),
      /not assigned/,
    );
  });

  void it("renders exact DNS records without hosts or upstream resolvers", () => {
    const config = createLabNetworkConfig(labIp, interfaces);
    const rendered = createDnsmasqConfig(config);
    assert.match(rendered, /^listen-address=192\.168\.50\.1$/m);
    assert.match(rendered, /^bind-interfaces$/m);
    assert.match(rendered, /^no-resolv$/m);
    assert.match(rendered, /^no-hosts$/m);
    assert.match(rendered, /^host-record=swds\.test,192\.168\.50\.1$/m);
    assert.match(rendered, /^host-record=swds-login\.test,192\.168\.50\.1$/m);
    assert.doesNotMatch(rendered, /^(?:server|address|resolv-file)=/m);
  });

  void it("publishes only the three fixed backend routes through Caddy", async () => {
    const config = createLabNetworkConfig(labIp, interfaces);
    const template = await readFile(
      resolve(process.cwd(), "infra/Caddyfile.template"),
      "utf8",
    );
    const rendered = createCaddyfile(template, config, "/lab/project");
    assert.equal(
      (rendered.match(/^\s*bind 192\.168\.50\.1 127\.0\.0\.1$/gm) ?? []).length,
      1,
    );
    assert.equal(
      (rendered.match(/^\s*bind 192\.168\.50\.1$/gm) ?? []).length,
      1,
    );
    assert.equal((rendered.match(/^https:\/\//gm) ?? []).length, 2);
    assert.match(
      rendered,
      /path \/lab\/passkey\/setup \/api\/lab\/passkey\/\*/,
    );
    assert.match(rendered, /127\.0\.0\.1:4100/);
    assert.match(rendered, /127\.0\.0\.1:4200/);
    assert.match(rendered, /127\.0\.0\.1:4300/);
    assert.doesNotMatch(rendered, /4101|4301|example\.com|{{/);
  });
});
