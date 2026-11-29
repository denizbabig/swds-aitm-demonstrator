export type Migration = {
  version: number;
  sql: string;
};

export const databaseMigrations: readonly Migration[] = [
  {
    version: 1,
    sql: `
      CREATE TABLE lab_account (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        totp_secret TEXT NOT NULL,
        last_accepted_totp_step INTEGER,
        auth_generation INTEGER NOT NULL DEFAULT 1 CHECK (auth_generation >= 1),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        CHECK (email = lower(email)),
        CHECK (last_accepted_totp_step IS NULL OR last_accepted_totp_step >= 0)
      ) STRICT;

      CREATE TABLE webauthn_credential (
        credential_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL UNIQUE REFERENCES lab_account(id) ON DELETE RESTRICT,
        public_key BLOB NOT NULL,
        counter INTEGER NOT NULL CHECK (counter >= 0),
        device_type TEXT NOT NULL CHECK (device_type IN ('singleDevice', 'multiDevice')),
        backed_up INTEGER NOT NULL CHECK (backed_up IN (0, 1)),
        transports_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      ) STRICT;
    `,
  },
] as const;
