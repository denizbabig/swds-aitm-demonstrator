import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";

const KEY_LENGTH = 64;
const SALT_LENGTH = 16;

type ScryptProfile = {
  prefix: string;
  cost: number;
  blockSize: number;
  parallelization: number;
  maxMemory: number;
};

const CURRENT_PROFILE: ScryptProfile = {
  prefix: "scrypt-v2",
  cost: 131_072,
  blockSize: 8,
  parallelization: 1,
  maxMemory: 160 * 1024 * 1024,
};

const LEGACY_PROFILES: readonly ScryptProfile[] = [
  {
    prefix: "scrypt-v1",
    cost: 16_384,
    blockSize: 8,
    parallelization: 1,
    maxMemory: 32 * 1024 * 1024,
  },
];
const ACCEPTED_PROFILES = [CURRENT_PROFILE, ...LEGACY_PROFILES] as const;

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_LENGTH);
  const hash = await deriveKey(password, salt, CURRENT_PROFILE);
  return [
    CURRENT_PROFILE.prefix,
    `N=${CURRENT_PROFILE.cost}`,
    `r=${CURRENT_PROFILE.blockSize}`,
    `p=${CURRENT_PROFILE.parallelization}`,
    salt.toString("base64url"),
    hash.toString("base64url"),
  ].join("$");
}

export async function verifyPassword(
  password: string,
  encoded: string,
): Promise<boolean> {
  const parsed = parseHash(encoded);
  if (parsed === null) return false;

  const actual = await deriveKey(password, parsed.salt, parsed.profile);
  return (
    actual.length === parsed.hash.length && timingSafeEqual(actual, parsed.hash)
  );
}

export function passwordHashNeedsUpgrade(encoded: string): boolean {
  return parseHash(encoded)?.profile !== CURRENT_PROFILE;
}

function parseHash(
  encoded: string,
): { salt: Buffer; hash: Buffer; profile: ScryptProfile } | null {
  const [
    prefix,
    cost,
    blockSize,
    parallelization,
    encodedSalt,
    encodedHash,
    extra,
  ] = encoded.split("$");
  const profile = ACCEPTED_PROFILES.find(
    (candidate) =>
      prefix === candidate.prefix &&
      cost === `N=${candidate.cost}` &&
      blockSize === `r=${candidate.blockSize}` &&
      parallelization === `p=${candidate.parallelization}`,
  );
  if (
    profile === undefined ||
    encodedSalt === undefined ||
    encodedHash === undefined ||
    extra !== undefined
  ) {
    return null;
  }

  try {
    const salt = Buffer.from(encodedSalt, "base64url");
    const hash = Buffer.from(encodedHash, "base64url");
    if (salt.length !== SALT_LENGTH || hash.length !== KEY_LENGTH) return null;
    return { salt, hash, profile };
  } catch {
    return null;
  }
}

function deriveKey(
  password: string,
  salt: Buffer,
  profile: ScryptProfile,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(
      password,
      salt,
      KEY_LENGTH,
      {
        N: profile.cost,
        r: profile.blockSize,
        p: profile.parallelization,
        maxmem: profile.maxMemory,
      },
      (error, derivedKey) => {
        if (error) reject(error);
        else resolve(derivedKey);
      },
    );
  });
}
