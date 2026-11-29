import { resolve } from "node:path";

import {
  createLabDoctorChecks,
  runDoctorChecks,
} from "../src/infrastructure/doctor.js";

const projectRoot = resolve(import.meta.dirname, "..");
let checks;
try {
  checks = await createLabDoctorChecks(projectRoot);
} catch (error) {
  const detail = error instanceof Error ? error.message : "Unknown error";
  process.stderr.write(`✗ Konfiguration: ${detail}\n`);
  process.exitCode = 1;
  process.exit();
}

const results = await runDoctorChecks(checks);
for (const result of results) {
  const stream = result.ok ? process.stdout : process.stderr;
  stream.write(`${result.ok ? "✓" : "✗"} ${result.name}: ${result.detail}\n`);
}
if (results.some((result) => !result.ok)) process.exitCode = 1;
