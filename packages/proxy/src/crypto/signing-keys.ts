import { randomUUID } from "node:crypto";
import { createLocalJWKSet, generateKeyPair, exportJWK, importJWK, jwtVerify, SignJWT, type JWK, type JWTPayload } from "jose";
import { config } from "../config.js";
import { prisma } from "../db.js";
import { Prisma } from "../generated/prisma/client.js";
import { createLogger } from "../logger.js";

const log = createLogger("signing-keys");

const ALG = "ES256";

// How long a retired key's public JWK stays published in JWKS after rotation.
// Must comfortably exceed the longest access token lifetime (15 minutes,
// §1.9) plus the JWKS Cache-Control max-age below (1 hour), so a resource
// server holding a stale cached JWKS can still verify a token signed just
// before rotation.
const RETIRED_KEY_RETENTION_MS = 2 * 60 * 60 * 1000;

async function generateSigningKey(): Promise<{ kid: string; publicJwk: JWK; privateJwk: JWK }> {
  const { publicKey, privateKey } = await generateKeyPair(ALG, { extractable: true });
  const kid = randomUUID();
  const publicJwk = await exportJWK(publicKey);
  const privateJwk = await exportJWK(privateKey);
  publicJwk["kid"] = kid;
  publicJwk["alg"] = ALG;
  publicJwk["use"] = "sig";
  privateJwk["kid"] = kid;
  privateJwk["alg"] = ALG;
  return { kid, publicJwk, privateJwk };
}

/** Generates a new key and stores it as the active key. Only called when no active key
 * was found, so callers each do their own findFirst first — this just owns the write.
 *
 * The partial unique index "signing_keys_single_active" (see schema.prisma) allows only
 * one row with retired_at IS NULL, so two concurrent callers cannot both succeed: the
 * loser gets P2002 and returns the winner's key instead, so no caller ever ends up
 * holding a key that isn't the active one. */
async function createAndActivateKey(): Promise<{ kid: string; privateJwk: JWK }> {
  // Bounded retry: the loser's re-read can only come back empty if a rotation
  // retired the winner in between, which is vanishingly rare; one more attempt covers it.
  for (let attempt = 0; attempt < 3; attempt++) {
    const { kid, publicJwk, privateJwk } = await generateSigningKey();
    try {
      await prisma.signingKey.create({
        data: {
          kid,
          algorithm: ALG,
          publicJwk: publicJwk as object,
          privateJwk: privateJwk as object,
          activatedAt: new Date(),
        },
      });
    } catch (err) {
      if (!(err instanceof Prisma.PrismaClientKnownRequestError) || err.code !== "P2002") throw err;
      const winner = await prisma.signingKey.findFirst({
        where: { retiredAt: null },
        select: { kid: true, privateJwk: true },
      });
      if (winner) return winner as { kid: string; privateJwk: JWK };
      continue;
    }
    log.info({ kid }, "Generated initial signing key");
    return { kid, privateJwk };
  }
  throw new Error("Could not create or find an active signing key");
}

/** Ensures an active signing key exists, generating one on first startup if needed.
 * Returns only the kid — never private key material. Call this (not
 * getSigningKeyForSigning) anywhere the private key itself isn't actually needed. */
export async function ensureActiveSigningKey(): Promise<{ kid: string }> {
  const existing = await prisma.signingKey.findFirst({
    where: { retiredAt: null },
    select: { kid: true },
  });
  if (existing) return existing;
  const { kid } = await createAndActivateKey();
  return { kid };
}

/** The only function in this module that reads private key material out of the
 * database. Used exclusively by signJwt(). */
async function getSigningKeyForSigning(): Promise<{ kid: string; privateJwk: JWK }> {
  const existing = await prisma.signingKey.findFirst({
    where: { retiredAt: null },
    select: { kid: true, privateJwk: true },
  });
  if (existing) return existing as { kid: string; privateJwk: JWK };
  return createAndActivateKey();
}

/** Generates a new active key and retires the previous one. Both remain published in
 * JWKS (see getJwks) until the retired key ages out, so in-flight tokens keep verifying.
 *
 * `compromised` instead deletes every existing key row (retired ones too: a database
 * exposure leaks all stored private keys, not just the active one) in the same
 * transaction, so only the new key is ever published again. Tokens signed by a deleted
 * key stop verifying at once, which is the point. Nothing references SigningKey.kid
 * (tokens carry it only in their header), so deletion leaves no dangling rows. */
export async function rotateSigningKey(options: { compromised?: boolean } = {}): Promise<{ kid: string; removedKids: string[] }> {
  const current = await prisma.signingKey.findFirst({
    where: { retiredAt: null },
    select: { kid: true },
  });
  const { kid, publicJwk, privateJwk } = await generateSigningKey();

  const data = {
    kid,
    algorithm: ALG,
    publicJwk: publicJwk as object,
    privateJwk: privateJwk as object,
    activatedAt: new Date(),
  };
  // Old rows go before the insert; the single-active index would reject the
  // new key otherwise.
  const existing = options.compromised ? await prisma.signingKey.findMany({ select: { kid: true } }) : [];
  const ops: Prisma.PrismaPromise<unknown>[] = [];
  if (options.compromised) ops.push(prisma.signingKey.deleteMany({ where: { kid: { in: existing.map((k) => k.kid) } } }));
  else if (current) ops.push(prisma.signingKey.update({ where: { kid: current.kid }, data: { retiredAt: new Date() } }));
  ops.push(prisma.signingKey.create({ data }));
  await prisma.$transaction(ops);

  const removedKids = existing.map((k) => k.kid);
  log.info({ newKid: kid, retiredKid: current?.kid ?? null, removedKids }, options.compromised ? "Rotated signing key (compromised: old keys deleted)" : "Rotated signing key");
  return { kid, removedKids };
}

/** Active key plus any retired key still within its verification grace period. Only
 * publicJwk is selected — private key material never leaves the database on this path. */
export async function getJwks(): Promise<{ keys: JWK[] }> {
  const cutoff = new Date(Date.now() - RETIRED_KEY_RETENTION_MS);
  const keys = await prisma.signingKey.findMany({
    where: { OR: [{ retiredAt: null }, { retiredAt: { gt: cutoff } }] },
    select: { publicJwk: true },
  });
  return { keys: keys.map((k) => k.publicJwk as JWK) };
}

/** Low-level signing primitive: signs `payload` with the active key. Callers (T14's
 * token endpoint in particular) are responsible for constructing the payload itself,
 * including the single-string `aud` requirement in §5. */
export async function signJwt(payload: JWTPayload, expiresIn: string | number): Promise<string> {
  const key = await getSigningKeyForSigning();
  const privateKey = await importJWK(key.privateJwk, ALG);
  // jose's setExpirationTime() treats a bare number as an ABSOLUTE Unix
  // timestamp, not a relative duration — a numeric `expiresIn` here would
  // silently mint an already-expired token (e.g. 900 -> Jan 1 1970 00:15
  // UTC). Every caller of this function means "N seconds from now," so
  // normalize a number to jose's own relative-duration string form first.
  const jwtExpiresIn = typeof expiresIn === "number" ? `${expiresIn}s` : expiresIn;
  return new SignJWT(payload)
    // typ per RFC 9068 §2.1, so a JWT minted for another purpose by this issuer
    // can't be presented as an access token. Every caller of this function signs
    // access tokens (via mintAccessToken).
    .setProtectedHeader({ alg: ALG, kid: key.kid, typ: "at+jwt" })
    .setIssuedAt()
    .setExpirationTime(jwtExpiresIn)
    .sign(privateKey);
}

/** The token is not a valid, unexpired access token signed by this issuer. The
 * token endpoint turns this into invalid_grant. The message never includes the token. */
export class AccessTokenVerificationError extends Error {
  constructor(reason: string) {
    super(`access token rejected: ${reason}`);
    this.name = "AccessTokenVerificationError";
  }
}

const nonEmptyString = (v: unknown): v is string => typeof v === "string" && v.length > 0;

/** Verifies an access token this proxy signed (e.g. an RFC 8693 subject token)
 * against exactly the key set getJwks() publishes, so a token verifies here for as
 * long as it would at a resource server. Checks signature, typ, iss and exp, then
 * the claims mintAccessToken always sets. No clock tolerance: the same process
 * minted it, and the exchange caps its lifetime by this exp.
 *
 * Reads the key set from the database on every call (signing-keys has no key cache). */
export async function verifyOwnAccessToken(token: string): Promise<JWTPayload> {
  try {
    const jwks = createLocalJWKSet(await getJwks());
    const { payload } = await jwtVerify(token, jwks, {
      issuer: config.issuerUrl,
      algorithms: [ALG],
      typ: "at+jwt",
      requiredClaims: ["exp"],
    });
    if (typeof payload.exp !== "number") throw new AccessTokenVerificationError("exp is not a number");
    if (!nonEmptyString(payload.sub)) throw new AccessTokenVerificationError("sub is missing");
    if (!nonEmptyString(payload["client_id"])) throw new AccessTokenVerificationError("client_id is missing");
    if (!nonEmptyString(payload.aud)) throw new AccessTokenVerificationError("aud must be a single string");
    return payload;
  } catch (err) {
    if (err instanceof AccessTokenVerificationError) throw err;
    // jose messages describe the failed check ("exp" claim timestamp check failed), not the token.
    throw new AccessTokenVerificationError(err instanceof Error ? err.message : "verification failed");
  }
}
