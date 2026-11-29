import { resolve } from "node:path";

import { startAuthServer } from "../src/swds/auth-server.js";

const projectRoot = resolve(import.meta.dirname, "..");
const server = await startAuthServer({
  databasePath: resolve(projectRoot, "var", "swds-lab.sqlite"),
  staticAssetsPath: resolve(projectRoot, "dist", "browser"),
});

process.stdout.write(
  `SWDS application: http://${server.address.address}:${server.address.port}\n`,
);
process.stdout.write(
  `SWDS passkey setup: http://${server.setupAddress.address}:${server.setupAddress.port}\n`,
);
process.stdout.write(
  `Local SWDS control: http://${server.controlAddress.address}:${server.controlAddress.port}\n`,
);

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => {
    void server.close().then(() => process.exit(0));
  });
}
