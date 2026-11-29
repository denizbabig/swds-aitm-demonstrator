import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { certificatePaths } from "../src/infrastructure/certificates.js";
import { startRelayServers } from "../src/relay/relay-server.js";
import { SwdsClient } from "../src/relay/swds-client.js";

const projectRoot = resolve(import.meta.dirname, "..");
const ca = await readFile(certificatePaths(projectRoot).rootCertificate);
const servers = await startRelayServers({
  staticAssetsPath: resolve(projectRoot, "dist", "browser"),
  swdsClient: new SwdsClient({ kind: "lab-https", ca }),
});

process.stdout.write(
  `Phishing laboratory: http://${servers.publicAddress.address}:${servers.publicAddress.port}\n`,
);
process.stdout.write(
  `Relay dashboard: http://${servers.dashboardAddress.address}:${servers.dashboardAddress.port}\n`,
);

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => {
    void servers.close().then(() => process.exit(0));
  });
}
