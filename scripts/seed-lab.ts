import { resolve } from "node:path";

import { seedLabEnvironment } from "../src/swds/seed.js";

const projectRoot = resolve(import.meta.dirname, "..");
const result = await seedLabEnvironment({
  databasePath: resolve(projectRoot, "var", "swds-lab.sqlite"),
  setupDirectory: resolve(projectRoot, "var", "setup"),
});

// The setup file is the only intended place to read the generated lab credentials.
process.stdout.write(`${result.setupFile}\n`);
