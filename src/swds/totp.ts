import * as OTPAuth from "otpauth";

import { SWDS_RP_NAME } from "./config.js";

export function createTotpSecret(): string {
  return new OTPAuth.Secret({ size: 20 }).base32;
}

export function createTotp(secret: string, email: string): OTPAuth.TOTP {
  return new OTPAuth.TOTP({
    issuer: SWDS_RP_NAME,
    label: email,
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    secret: OTPAuth.Secret.fromBase32(secret),
  });
}

export function createTotpUri(secret: string, email: string): string {
  return createTotp(secret, email).toString();
}

export function readTotpSecret(uri: string, expectedEmail?: string): string {
  const parsed = OTPAuth.URI.parse(uri);
  if (!(parsed instanceof OTPAuth.TOTP)) {
    throw new Error("The setup URI is not a TOTP credential.");
  }
  if (
    expectedEmail !== undefined &&
    (parsed.issuer !== SWDS_RP_NAME || parsed.label !== expectedEmail)
  ) {
    throw new Error("The setup URI is not bound to the SWDS lab account.");
  }
  return parsed.secret.base32;
}
