import { DatabaseSync } from "node:sqlite";

import { databaseMigrations, type Migration } from "./migrations.js";

export function openDatabase(path: string): DatabaseSync {
  const database = new DatabaseSync(path, {
    open: true,
    enableForeignKeyConstraints: true,
    allowExtension: false,
  });
  database.enableDefensive(true);
  database.exec("PRAGMA busy_timeout = 5000;");
  applyMigrations(database);
  return database;
}

export function applyMigrations(
  database: DatabaseSync,
  migrations: readonly Migration[] = databaseMigrations,
): void {
  database.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      applied_at TEXT NOT NULL
    ) STRICT;
  `);

  const applied = new Set(
    database
      .prepare("SELECT version FROM schema_migrations ORDER BY version")
      .all()
      .map((row) => Number(row.version)),
  );

  for (const migration of migrations) {
    if (applied.has(migration.version)) continue;

    database.exec("BEGIN IMMEDIATE;");
    try {
      database.exec(migration.sql);
      const result = database
        .prepare(
          "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
        )
        .run(migration.version, new Date().toISOString());
      if (result.changes !== 1) {
        throw new Error(`Migration ${migration.version} was not recorded.`);
      }
      database.exec("COMMIT;");
    } catch (error) {
      if (database.isTransaction) database.exec("ROLLBACK;");
      throw error;
    }
  }
}
