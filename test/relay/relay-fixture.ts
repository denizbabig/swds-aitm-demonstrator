import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import type { AuthMode } from "../../src/shared/contracts.js";
import { createRunId } from "../../src/shared/ids.js";
import { EventJournal } from "../../src/relay/event-journal.js";
import { createRelayApps } from "../../src/relay/relay-app.js";
import { RelayService } from "../../src/relay/relay-service.js";
import { SwdsClient } from "../../src/relay/swds-client.js";
import { createAuthFixture, type AuthFixture } from "../swds/auth-fixture.js";
import { directControlClient } from "./control-fixture.js";

export type RelayFixture = {
  swds: AuthFixture;
  eventJournal: EventJournal;
  relayService: RelayService;
  publicApp: ReturnType<typeof createRelayApps>["publicApp"];
  dashboardApp: ReturnType<typeof createRelayApps>["dashboardApp"];
  reportedErrors: unknown[];
  closeSwds: () => Promise<void>;
  close: () => Promise<void>;
};

export async function createRelayFixture(
  options: { mode?: AuthMode } = {},
): Promise<RelayFixture> {
  const mode = options.mode ?? "totp";
  const swds = createAuthFixture({ mode });
  const swdsServer = await listen(swds.app);
  const address = requireAddress(swdsServer);
  const runId = createRunId();
  const eventJournal = new EventJournal(runId);
  const relayService = new RelayService(
    new SwdsClient({
      kind: "test-loopback-http",
      baseUrl: new URL(`http://127.0.0.1:${address.port}/`),
    }),
    directControlClient(swds.authCoordinator),
    eventJournal,
    { runId, clock: swds.clock, mode },
  );
  const reportedErrors: unknown[] = [];
  const apps = createRelayApps({
    relayService,
    eventJournal,
    reportError: (error) => reportedErrors.push(error),
  });
  let swdsClosed = false;
  const closeSwds = async (): Promise<void> => {
    if (swdsClosed) return;
    swdsClosed = true;
    await closeServer(swdsServer);
  };
  return {
    swds,
    eventJournal,
    relayService,
    ...apps,
    reportedErrors,
    closeSwds,
    close: async () => {
      await closeSwds();
      swds.close();
    },
  };
}

export function listen(
  app: ReturnType<typeof createRelayApps>["publicApp"],
): Promise<Server> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => reject(error);
    const server = app.listen(0, "127.0.0.1", () => {
      server.off("error", onError);
      resolve(server);
    });
    server.once("error", onError);
  });
}

export function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

export function requireAddress(server: Server): AddressInfo {
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("The test server did not expose a TCP address.");
  }
  return address;
}
