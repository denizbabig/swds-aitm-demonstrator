import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { z } from "zod";

import { LAB_ACCOUNT_ID } from "../config.js";

const accountRowSchema = z.object({
  id: z.string(),
  email: z.string().email(),
  display_name: z.string(),
  password_hash: z.string(),
  totp_secret: z.string(),
  last_accepted_totp_step: z.number().int().nonnegative().nullable(),
  auth_generation: z.number().int().positive(),
  created_at: z.string().datetime(),
  updated_at: z.string().datetime(),
});

const credentialRowSchema = z.object({
  credential_id: z.string(),
  account_id: z.string(),
  public_key: z.instanceof(Uint8Array),
  counter: z.number().int().nonnegative(),
  device_type: z.enum(["singleDevice", "multiDevice"]),
  backed_up: z.union([z.literal(0), z.literal(1)]),
  transports_json: z.string(),
  created_at: z.string().datetime(),
});

export type LabAccount = {
  id: string;
  email: string;
  displayName: string;
  passwordHash: string;
  totpSecret: string;
  lastAcceptedTotpStep: number | null;
  authGeneration: number;
  createdAt: string;
  updatedAt: string;
};

export type WebAuthnCredentialRecord = {
  credentialId: string;
  accountId: string;
  publicKey: Uint8Array;
  counter: number;
  deviceType: "singleDevice" | "multiDevice";
  backedUp: boolean;
  transports: string[];
  createdAt: string;
};

export class LabRepository {
  constructor(private readonly database: DatabaseSync) {}

  getAccount(): LabAccount | null {
    const row = this.database
      .prepare(
        `SELECT id, email, display_name, password_hash, totp_secret,
                last_accepted_totp_step, auth_generation, created_at, updated_at
           FROM lab_account
          WHERE id = ?`,
      )
      .get(LAB_ACCOUNT_ID);
    return row === undefined ? null : mapAccount(row);
  }

  insertAccount(input: {
    email: string;
    displayName: string;
    passwordHash: string;
    totpSecret: string;
    createdAt: string;
  }): LabAccount {
    return this.inTransaction(() => {
      const result = this.database
        .prepare(
          `INSERT INTO lab_account (
             id, email, display_name, password_hash, totp_secret,
             last_accepted_totp_step, auth_generation, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, NULL, 1, ?, ?)`,
        )
        .run(
          LAB_ACCOUNT_ID,
          input.email,
          input.displayName,
          input.passwordHash,
          input.totpSecret,
          input.createdAt,
          input.createdAt,
        );
      if (result.changes !== 1)
        throw new Error("The lab account was not inserted.");

      const account = this.getAccount();
      if (account === null)
        throw new Error("The inserted lab account could not be read back.");
      return account;
    });
  }

  advanceTotpStep(step: number, updatedAt: string): boolean {
    const result = this.database
      .prepare(
        `UPDATE lab_account
            SET last_accepted_totp_step = ?, updated_at = ?
          WHERE id = ?
            AND (last_accepted_totp_step IS NULL OR last_accepted_totp_step < ?)`,
      )
      .run(step, updatedAt, LAB_ACCOUNT_ID, step);
    return result.changes === 1;
  }

  incrementAuthGeneration(updatedAt: string): number {
    const row = this.database
      .prepare(
        `UPDATE lab_account
            SET auth_generation = auth_generation + 1, updated_at = ?
          WHERE id = ?
        RETURNING auth_generation`,
      )
      .get(updatedAt, LAB_ACCOUNT_ID);
    if (row === undefined) {
      throw new Error("The lab account generation was not advanced.");
    }
    return z.number().int().positive().parse(row.auth_generation);
  }

  replacePasswordHash(
    expectedHash: string,
    replacementHash: string,
    updatedAt: string,
  ): boolean {
    const result = this.database
      .prepare(
        `UPDATE lab_account
            SET password_hash = ?, updated_at = ?
          WHERE id = ? AND password_hash = ?`,
      )
      .run(replacementHash, updatedAt, LAB_ACCOUNT_ID, expectedHash);
    return result.changes === 1;
  }

  getCredential(): WebAuthnCredentialRecord | null {
    const row = this.database
      .prepare(
        `SELECT credential_id, account_id, public_key, counter, device_type,
                backed_up, transports_json, created_at
           FROM webauthn_credential
          WHERE account_id = ?`,
      )
      .get(LAB_ACCOUNT_ID);
    return row === undefined ? null : mapCredential(row);
  }

  insertCredential(
    input: Omit<WebAuthnCredentialRecord, "accountId">,
  ): WebAuthnCredentialRecord {
    return this.inTransaction(() => {
      const result = this.database
        .prepare(
          `INSERT INTO webauthn_credential (
             credential_id, account_id, public_key, counter, device_type,
             backed_up, transports_json, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          input.credentialId,
          LAB_ACCOUNT_ID,
          input.publicKey,
          input.counter,
          input.deviceType,
          input.backedUp ? 1 : 0,
          JSON.stringify(input.transports),
          input.createdAt,
        );
      if (result.changes !== 1)
        throw new Error("The WebAuthn credential was not inserted.");

      const credential = this.getCredential();
      if (credential === null)
        throw new Error("The inserted credential could not be read back.");
      return credential;
    });
  }

  updateCredentialCounter(
    credentialId: string,
    expectedCounter: number,
    nextCounter: number,
  ): boolean {
    if (
      (expectedCounter > 0 || nextCounter > 0) &&
      nextCounter <= expectedCounter
    ) {
      return false;
    }
    const result = this.database
      .prepare(
        `UPDATE webauthn_credential
            SET counter = ?
          WHERE account_id = ?
            AND credential_id = ?
            AND counter = ?`,
      )
      .run(nextCounter, LAB_ACCOUNT_ID, credentialId, expectedCounter);
    return result.changes === 1;
  }

  private inTransaction<T>(operation: () => T): T {
    this.database.exec("BEGIN IMMEDIATE;");
    try {
      const result = operation();
      this.database.exec("COMMIT;");
      return result;
    } catch (error) {
      if (this.database.isTransaction) this.database.exec("ROLLBACK;");
      throw error;
    }
  }
}

function mapAccount(row: Record<string, SQLOutputValue>): LabAccount {
  const parsed = accountRowSchema.parse(row);
  return {
    id: parsed.id,
    email: parsed.email,
    displayName: parsed.display_name,
    passwordHash: parsed.password_hash,
    totpSecret: parsed.totp_secret,
    lastAcceptedTotpStep: parsed.last_accepted_totp_step,
    authGeneration: parsed.auth_generation,
    createdAt: parsed.created_at,
    updatedAt: parsed.updated_at,
  };
}

function mapCredential(
  row: Record<string, SQLOutputValue>,
): WebAuthnCredentialRecord {
  const parsed = credentialRowSchema.parse(row);
  const transports = z
    .array(z.string())
    .parse(JSON.parse(parsed.transports_json));
  return {
    credentialId: parsed.credential_id,
    accountId: parsed.account_id,
    publicKey: new Uint8Array(parsed.public_key),
    counter: parsed.counter,
    deviceType: parsed.device_type,
    backedUp: parsed.backed_up === 1,
    transports,
    createdAt: parsed.created_at,
  };
}
