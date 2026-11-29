import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import type { AuthMode } from "../shared/contracts.js";
import { AuthCoordinator } from "./auth-coordinator.js";
import { createAuthApp } from "./auth-app.js";
import { PasskeyRegistrationService } from "./passkey-registration.js";
import { openDatabase } from "./persistence/database.js";
import { LabRepository } from "./persistence/repository.js";
import { createSetupApps } from "./setup-app.js";

export type RunningAuthServer = {
  address: AddressInfo;
  setupAddress: AddressInfo;
  controlAddress: AddressInfo;
  close: () => Promise<void>;
};

export async function startAuthServer(options: {
  databasePath: string;
  port?: number;
  setupPort?: number;
  controlPort?: number;
  mode?: AuthMode;
  staticAssetsPath?: string;
}): Promise<RunningAuthServer> {
  const database = openDatabase(options.databasePath);
  const repository = new LabRepository(database);
  if (repository.getAccount() === null) {
    database.close();
    throw new Error("The lab account is missing. Run npm run lab:seed first.");
  }

  const authCoordinator = new AuthCoordinator(repository, {
    ...(options.mode === undefined ? {} : { mode: options.mode }),
  });
  const registrationService = new PasskeyRegistrationService(repository);
  const app = createAuthApp({
    authCoordinator,
    ...(options.staticAssetsPath === undefined
      ? {}
      : { staticAssetsPath: options.staticAssetsPath }),
  });
  const setupApps = createSetupApps({
    authCoordinator,
    registrationService,
    ...(options.staticAssetsPath === undefined
      ? {}
      : { staticAssetsPath: options.staticAssetsPath }),
  });

  let server: Server | null = null;
  let setupServer: Server | null = null;
  let controlServer: Server | null = null;
  try {
    server = await listen(app, options.port ?? 4200);
    setupServer = await listen(setupApps.publicApp, options.setupPort ?? 4100);
    controlServer = await listen(
      setupApps.controlApp,
      options.controlPort ?? 4101,
    );
  } catch (error) {
    if (server !== null) await closeServer(server);
    if (setupServer !== null) await closeServer(setupServer);
    if (controlServer !== null) await closeServer(controlServer);
    database.close();
    throw error;
  }

  const address = requireAddress(server);
  const setupAddress = requireAddress(setupServer);
  const controlAddress = requireAddress(controlServer);
  let closed = false;
  return {
    address,
    setupAddress,
    controlAddress,
    close: async () => {
      if (closed) return;
      closed = true;
      await Promise.all([
        closeServer(server),
        closeServer(setupServer),
        closeServer(controlServer),
      ]);
      database.close();
    },
  };
}

function listen(
  app: ReturnType<typeof createAuthApp>,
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
    throw new Error("The SWDS authentication server has no TCP address.");
  }
  return address;
}
