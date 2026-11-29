import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, rm, stat, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import { FixedClock } from "../../src/shared/clock.js";
import {
  LAB_ACCOUNT_DISPLAY_NAME,
  LAB_ACCOUNT_EMAIL,
} from "../../src/swds/config.js";
import { verifyPassword } from "../../src/swds/password.js";
import {
  applyMigrations,
  openDatabase,
} from "../../src/swds/persistence/database.js";
import { LabRepository } from "../../src/swds/persistence/repository.js";
import { seedLabEnvironment } from "../../src/swds/seed.js";
import { readTotpSecret } from "../../src/swds/totp.js";

void describe("SWDS persistence", () => {
  void it("migrates a clean database and is idempotent", () => {
    const database = openDatabase(":memory:");
    try {
      applyMigrations(database);
      const migrations = database
        .prepare("SELECT version FROM schema_migrations")
        .all();
      assert.deepEqual(
        migrations.map((row) => Number(row.version)),
        [1],
      );
      assert.ok(
        database
          .prepare("SELECT name FROM sqlite_master WHERE name = 'lab_account'")
          .get(),
      );
      assert.ok(
        database
          .prepare(
            "SELECT name FROM sqlite_master WHERE name = 'webauthn_credential'",
          )
          .get(),
      );
    } finally {
      database.close();
    }
  });

  void it("rolls back every statement of a failed migration", () => {
    const database = new DatabaseSync(":memory:");
    try {
      assert.throws(() =>
        applyMigrations(database, [
          {
            version: 99,
            sql: "CREATE TABLE partial_write (id INTEGER); INSERT INTO missing_table VALUES (1);",
          },
        ]),
      );
      assert.equal(
        database
          .prepare(
            "SELECT name FROM sqlite_master WHERE name = 'partial_write'",
          )
          .get(),
        undefined,
      );
      assert.equal(
        database
          .prepare("SELECT version FROM schema_migrations WHERE version = 99")
          .get(),
        undefined,
      );
    } finally {
      database.close();
    }
  });

  void it("enforces the single-account and credential uniqueness constraints", () => {
    const database = openDatabase(":memory:");
    const repository = new LabRepository(database);
    try {
      repository.insertAccount(accountInput());
      assert.throws(() => repository.insertAccount(accountInput()));
      assert.throws(() =>
        database
          .prepare(
            `INSERT INTO lab_account (
               id, email, display_name, password_hash, totp_secret,
               auth_generation, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)`,
          )
          .run(
            "another-account",
            LAB_ACCOUNT_EMAIL,
            "Andere Person",
            "hash",
            "SECRET",
            "2026-10-25T12:00:00.000Z",
            "2026-10-25T12:00:00.000Z",
          ),
      );

      repository.insertCredential(credentialInput("credential-one"));
      assert.throws(() =>
        repository.insertCredential(credentialInput("credential-one")),
      );
      assert.throws(() =>
        repository.insertCredential(credentialInput("credential-two")),
      );
    } finally {
      database.close();
    }
  });

  void it("persists the monotonic TOTP replay step across process restarts", async () => {
    await withTemporaryDirectory((directory) => {
      const path = join(directory, "lab.sqlite");
      const firstDatabase = openDatabase(path);
      const firstRepository = new LabRepository(firstDatabase);
      firstRepository.insertAccount(accountInput());
      assert.equal(
        firstRepository.advanceTotpStep(100, "2026-10-25T12:00:00.000Z"),
        true,
      );
      assert.equal(
        firstRepository.advanceTotpStep(100, "2026-10-25T12:00:01.000Z"),
        false,
      );
      assert.equal(
        firstRepository.advanceTotpStep(99, "2026-10-25T12:00:02.000Z"),
        false,
      );
      firstDatabase.close();

      const secondDatabase = openDatabase(path);
      try {
        const secondRepository = new LabRepository(secondDatabase);
        assert.equal(secondRepository.getAccount()?.lastAcceptedTotpStep, 100);
        assert.equal(
          secondRepository.advanceTotpStep(101, "2026-10-25T12:00:03.000Z"),
          true,
        );
      } finally {
        secondDatabase.close();
      }
    });
  });

  void it("advances a credential counter only from the expected stored value", () => {
    const database = openDatabase(":memory:");
    const repository = new LabRepository(database);
    try {
      repository.insertAccount(accountInput());
      repository.insertCredential({
        ...credentialInput("credential-one"),
        counter: 4,
      });

      assert.equal(
        repository.updateCredentialCounter("credential-one", 3, 5),
        false,
      );
      assert.equal(repository.getCredential()?.counter, 4);
      assert.equal(
        repository.updateCredentialCounter("credential-one", 4, 3),
        false,
      );
      assert.equal(repository.getCredential()?.counter, 4);
      assert.equal(
        repository.updateCredentialCounter("another-credential", 4, 5),
        false,
      );
      assert.equal(
        repository.updateCredentialCounter("credential-one", 4, 5),
        true,
      );
      assert.equal(repository.getCredential()?.counter, 5);
    } finally {
      database.close();
    }
  });

  void it("seeds once, resumes safely and keeps all setup material private", async () => {
    await withTemporaryDirectory(async (directory) => {
      const databasePath = join(directory, "data", "lab.sqlite");
      const setupDirectory = join(directory, "setup");
      const clock = new FixedClock(new Date("2026-10-25T12:00:00.000Z"));

      const first = await seedLabEnvironment({
        databasePath,
        setupDirectory,
        clock,
      });
      const second = await seedLabEnvironment({
        databasePath,
        setupDirectory,
        clock,
      });
      assert.equal(first.created, true);
      assert.equal(second.created, false);
      assert.equal(first.setupFile, second.setupFile);

      const setupMode = (await stat(first.setupFile)).mode & 0o777;
      const qrMode = (await stat(first.qrCodeFile)).mode & 0o777;
      const databaseMode = (await stat(databasePath)).mode & 0o777;
      const databaseDirectoryMode =
        (await stat(join(directory, "data"))).mode & 0o777;
      const directoryMode = (await stat(setupDirectory)).mode & 0o777;
      assert.equal(setupMode, 0o600);
      assert.equal(qrMode, 0o600);
      assert.equal(databaseMode, 0o600);
      assert.equal(databaseDirectoryMode, 0o700);
      assert.equal(directoryMode, 0o700);

      const material = JSON.parse(await readFile(first.setupFile, "utf8")) as {
        password: string;
        totpUri: string;
      };
      const database = openDatabase(databasePath);
      try {
        const account = new LabRepository(database).getAccount();
        assert.ok(account);
        assert.equal(account.email, LAB_ACCOUNT_EMAIL);
        assert.equal(account.displayName, LAB_ACCOUNT_DISPLAY_NAME);
        assert.equal(account.totpSecret, readTotpSecret(material.totpUri));
        assert.equal(
          await verifyPassword(material.password, account.passwordHash),
          true,
        );
      } finally {
        database.close();
      }

      const pngSignature = (await readFile(first.qrCodeFile)).subarray(0, 8);
      assert.deepEqual([...pngSignature], [137, 80, 78, 71, 13, 10, 26, 10]);
    });
  });

  void it("fails loudly instead of silently replacing missing setup material", async () => {
    await withTemporaryDirectory(async (directory) => {
      const databasePath = join(directory, "lab.sqlite");
      const setupDirectory = join(directory, "setup");
      const result = await seedLabEnvironment({ databasePath, setupDirectory });
      await chmod(result.setupFile, 0o600);
      await unlink(result.setupFile);

      await assert.rejects(
        seedLabEnvironment({ databasePath, setupDirectory }),
        /setup file is missing/,
      );
    });
  });
});

function accountInput(): {
  email: string;
  displayName: string;
  passwordHash: string;
  totpSecret: string;
  createdAt: string;
} {
  return {
    email: LAB_ACCOUNT_EMAIL,
    displayName: LAB_ACCOUNT_DISPLAY_NAME,
    passwordHash: "test-password-hash",
    totpSecret: "JBSWY3DPEHPK3PXP",
    createdAt: "2026-10-25T12:00:00.000Z",
  };
}

function credentialInput(credentialId: string) {
  return {
    credentialId,
    publicKey: new Uint8Array([1, 2, 3]),
    counter: 0,
    deviceType: "multiDevice" as const,
    backedUp: true,
    transports: ["internal"],
    createdAt: "2026-10-25T12:00:00.000Z",
  };
}

async function withTemporaryDirectory(
  operation: (path: string) => Promise<void> | void,
): Promise<void> {
  const path = await mkdtemp(join(tmpdir(), "swds-persistence-test-"));
  try {
    await operation(path);
  } finally {
    await rm(path, { recursive: true, force: true });
  }
}
