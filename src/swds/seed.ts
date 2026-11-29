import {
  chmod,
  mkdir,
  readFile,
  rename,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import { dirname, join } from "node:path";
import { randomBytes } from "node:crypto";
import QRCode from "qrcode";
import { z } from "zod";

import type { Clock } from "../shared/clock.js";
import { systemClock } from "../shared/clock.js";
import { LAB_ACCOUNT_DISPLAY_NAME, LAB_ACCOUNT_EMAIL } from "./config.js";
import {
  hashPassword,
  passwordHashNeedsUpgrade,
  verifyPassword,
} from "./password.js";
import { openDatabase } from "./persistence/database.js";
import { LabRepository } from "./persistence/repository.js";
import { createTotpSecret, createTotpUri, readTotpSecret } from "./totp.js";

const setupMaterialSchema = z
  .object({
    version: z.literal(1),
    email: z.literal(LAB_ACCOUNT_EMAIL),
    displayName: z.literal(LAB_ACCOUNT_DISPLAY_NAME),
    password: z.string().min(20).max(128),
    totpUri: z.string().startsWith("otpauth://totp/").max(2048),
  })
  .strict();

type SetupMaterial = z.infer<typeof setupMaterialSchema>;

export type SeedResult = {
  created: boolean;
  setupFile: string;
  qrCodeFile: string;
};

export async function seedLabEnvironment(options: {
  databasePath: string;
  setupDirectory: string;
  clock?: Clock;
}): Promise<SeedResult> {
  const clock = options.clock ?? systemClock;
  const setupFile = join(options.setupDirectory, "lab-setup.json");
  const qrCodeFile = join(options.setupDirectory, "totp-setup.png");

  await mkdir(options.setupDirectory, { recursive: true, mode: 0o700 });
  await chmod(options.setupDirectory, 0o700);
  const databaseDirectory = dirname(options.databasePath);
  await mkdir(databaseDirectory, { recursive: true, mode: 0o700 });
  await chmod(databaseDirectory, 0o700);

  const database = openDatabase(options.databasePath);
  await chmod(options.databasePath, 0o600);
  const repository = new LabRepository(database);

  try {
    const existingAccount = repository.getAccount();
    const existingMaterial = await readSetupMaterial(setupFile);

    if (existingAccount !== null && existingMaterial === null) {
      throw new Error(
        "The lab account exists, but its local setup file is missing.",
      );
    }

    const material = existingMaterial ?? createSetupMaterial();
    if (existingMaterial === null) {
      await writeSetupMaterial(setupFile, material);
    }

    if (existingAccount !== null) {
      const passwordMatches = await verifyPassword(
        material.password,
        existingAccount.passwordHash,
      );
      const materialMatches =
        existingAccount.email === material.email &&
        existingAccount.displayName === material.displayName &&
        existingAccount.totpSecret ===
          readTotpSecret(material.totpUri, material.email) &&
        passwordMatches;
      if (!materialMatches) {
        throw new Error(
          "The local setup material does not match the persisted lab account.",
        );
      }
      if (passwordHashNeedsUpgrade(existingAccount.passwordHash)) {
        const upgradedHash = await hashPassword(material.password);
        const replaced = repository.replacePasswordHash(
          existingAccount.passwordHash,
          upgradedHash,
          clock.now().toISOString(),
        );
        if (!replaced) {
          throw new Error("The lab password hash could not be upgraded.");
        }
      }
      if (!(await fileExists(qrCodeFile))) {
        await writeQrCode(qrCodeFile, material.totpUri);
      }
      return { created: false, setupFile, qrCodeFile };
    }

    const totpSecret = readTotpSecret(material.totpUri, material.email);
    if (!(await fileExists(qrCodeFile))) {
      await writeQrCode(qrCodeFile, material.totpUri);
    }

    repository.insertAccount({
      email: material.email,
      displayName: material.displayName,
      passwordHash: await hashPassword(material.password),
      totpSecret,
      createdAt: clock.now().toISOString(),
    });

    return { created: true, setupFile, qrCodeFile };
  } finally {
    database.close();
  }
}

function createSetupMaterial(): SetupMaterial {
  const password = `SWDS-${randomBytes(18).toString("base64url")}!`;
  const secret = createTotpSecret();
  return {
    version: 1,
    email: LAB_ACCOUNT_EMAIL,
    displayName: LAB_ACCOUNT_DISPLAY_NAME,
    password,
    totpUri: createTotpUri(secret, LAB_ACCOUNT_EMAIL),
  };
}

async function readSetupMaterial(path: string): Promise<SetupMaterial | null> {
  try {
    const content = await readFile(path, "utf8");
    await chmod(path, 0o600);
    return setupMaterialSchema.parse(JSON.parse(content));
  } catch (error) {
    if (isFileNotFound(error)) return null;
    throw error;
  }
}

async function writeSetupMaterial(
  path: string,
  material: SetupMaterial,
): Promise<void> {
  const temporaryPath = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    await writeFile(temporaryPath, `${JSON.stringify(material, null, 2)}\n`, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600,
    });
    await rename(temporaryPath, path);
    await chmod(path, 0o600);
  } catch (error) {
    await unlink(temporaryPath).catch(() => undefined);
    throw error;
  }
}

async function writeQrCode(path: string, uri: string): Promise<void> {
  const temporaryPath = `${path}.${randomBytes(8).toString("hex")}.tmp.png`;
  try {
    await QRCode.toFile(temporaryPath, uri, {
      type: "png",
      errorCorrectionLevel: "M",
      margin: 4,
      width: 512,
    });
    await chmod(temporaryPath, 0o600);
    await rename(temporaryPath, path);
    await chmod(path, 0o600);
  } catch (error) {
    await unlink(temporaryPath).catch(() => undefined);
    throw error;
  }
}

async function fileExists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch (error) {
    if (isFileNotFound(error)) return false;
    throw error;
  }
}

function isFileNotFound(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}
