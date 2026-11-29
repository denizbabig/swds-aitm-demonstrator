import type { AuthCoordinator } from "../../src/swds/auth-coordinator.js";
import type { SwdsControlClientPort } from "../../src/relay/swds-control-client.js";

export const unreachableControlClient: SwdsControlClientPort = {
  resetAuthentication: () => Promise.reject(new Error("not reached")),
  readiness: () => Promise.reject(new Error("not reached")),
};

export function directControlClient(
  authCoordinator: AuthCoordinator,
): SwdsControlClientPort {
  return {
    resetAuthentication: ({ operationId, mode }) =>
      authCoordinator.resetAuthentication(operationId, mode),
    readiness: () => authCoordinator.readiness(),
  };
}
