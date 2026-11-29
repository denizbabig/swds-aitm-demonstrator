import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { createRunId } from "../shared/ids.js";
import { EventJournal } from "./event-journal.js";
import { createRelayApps } from "./relay-app.js";
import { RelayService } from "./relay-service.js";
import { SwdsControlClient } from "./swds-control-client.js";
import { SwdsClient, type SwdsClientPort } from "./swds-client.js";

export type RunningRelayServers = {
  publicAddress: AddressInfo;
  dashboardAddress: AddressInfo;
  close: () => Promise<void>;
};

export async function startRelayServers(
  options: {
    swdsPort?: number;
    swdsControlPort?: number;
    publicPort?: number;
    dashboardPort?: number;
    staticAssetsPath?: string;
    swdsClient?: SwdsClientPort;
  } = {},
): Promise<RunningRelayServers> {
  const runId = createRunId();
  const eventJournal = new EventJournal(runId);
  const relayService = new RelayService(
    options.swdsClient ??
      new SwdsClient({
        kind: "test-loopback-http",
        baseUrl: new URL(`http://127.0.0.1:${options.swdsPort ?? 4200}/`),
      }),
    new SwdsControlClient(
      new URL(`http://127.0.0.1:${options.swdsControlPort ?? 4101}/`),
    ),
    eventJournal,
    { runId, mode: "totp", ready: false },
  );
  const apps = createRelayApps({
    relayService,
    eventJournal,
    ...(options.staticAssetsPath === undefined
      ? {}
      : { staticAssetsPath: options.staticAssetsPath }),
  });

  let publicServer: Server | null = null;
  let dashboardServer: Server | null = null;
  try {
    publicServer = await listen(apps.publicApp, options.publicPort ?? 4300);
    dashboardServer = await listen(
      apps.dashboardApp,
      options.dashboardPort ?? 4301,
    );
  } catch (error) {
    if (publicServer !== null) await closeServer(publicServer);
    if (dashboardServer !== null) await closeServer(dashboardServer);
    throw error;
  }

  const publicAddress = requireAddress(publicServer);
  const dashboardAddress = requireAddress(dashboardServer);
  let closed = false;
  return {
    publicAddress,
    dashboardAddress,
    close: async () => {
      if (closed) return;
      closed = true;
      await Promise.all([
        closeServer(publicServer),
        closeServer(dashboardServer),
      ]);
    },
  };
}

function listen(
  app: ReturnType<typeof createRelayApps>["publicApp"],
  port: number,
): Promise<Server> {
  return new Promise((resolve, reject) => {
    const onError = (error: Error): void => reject(error);
    const server = app.listen(port, "127.0.0.1", () => {
      server.off("error", onError);
      resolve(server);
    });
    server.once("error", onError);
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function requireAddress(server: Server): AddressInfo {
  const address = server.address();
  if (address === null || typeof address === "string") {
    throw new Error("The relay server did not expose a TCP address.");
  }
  return address;
}
