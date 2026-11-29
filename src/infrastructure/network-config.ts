import { isIPv4 } from "node:net";
import type { NetworkInterfaceInfo } from "node:os";
import { resolve } from "node:path";
import { z } from "zod";

export const LAB_HOSTNAMES = ["swds.test", "swds-login.test"] as const;

export const labNetworkConfigSchema = z
  .object({
    version: z.literal(1),
    ip: z.string().refine(isPrivateIpv4, "Expected a private IPv4 address."),
    hostnames: z.tuple([z.literal("swds.test"), z.literal("swds-login.test")]),
  })
  .strict();

export type LabNetworkConfig = z.infer<typeof labNetworkConfigSchema>;

export function createLabNetworkConfig(
  ip: string,
  interfaces: NodeJS.Dict<NetworkInterfaceInfo[]>,
): LabNetworkConfig {
  if (!isPrivateIpv4(ip)) {
    throw new Error("The lab address must be a private IPv4 address.");
  }
  const assigned = Object.values(interfaces).some((addresses) =>
    addresses?.some(
      (address) =>
        address.family === "IPv4" &&
        !address.internal &&
        address.address === ip,
    ),
  );
  if (!assigned) {
    throw new Error("The lab address is not assigned to this laptop.");
  }
  return { version: 1, ip, hostnames: [...LAB_HOSTNAMES] };
}

export function createDnsmasqConfig(config: LabNetworkConfig): string {
  const parsed = labNetworkConfigSchema.parse(config);
  return [
    "port=53",
    `listen-address=${parsed.ip}`,
    "bind-interfaces",
    "no-resolv",
    "no-poll",
    "no-hosts",
    "domain-needed",
    "bogus-priv",
    "cache-size=0",
    `host-record=${parsed.hostnames[0]},${parsed.ip}`,
    `host-record=${parsed.hostnames[1]},${parsed.ip}`,
    "",
  ].join("\n");
}

export function createCaddyfile(
  template: string,
  config: LabNetworkConfig,
  projectRoot: string,
): string {
  const parsed = labNetworkConfigSchema.parse(config);
  const replacements = {
    "{{LAB_IP}}": parsed.ip,
    "{{LAB_CERT_FILE}}": resolve(projectRoot, "var/certs/swds-lab.pem"),
    "{{LAB_KEY_FILE}}": resolve(projectRoot, "var/certs/swds-lab-key.pem"),
  } as const;

  let rendered = template;
  for (const [marker, value] of Object.entries(replacements)) {
    rendered = rendered.replaceAll(marker, value);
  }
  if (rendered.includes("{{")) {
    throw new Error("The Caddyfile template contains an unknown marker.");
  }
  return rendered;
}

export function isPrivateIpv4(value: string): boolean {
  if (!isIPv4(value)) return false;
  const octets = value.split(".").map(Number);
  const first = octets[0];
  const second = octets[1];
  return (
    first === 10 ||
    (first === 172 && second !== undefined && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}
