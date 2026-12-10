import { randomUUID } from "node:crypto";
import { signJwt } from "./signing-keys.js";
import { lookupResourceServer } from "../resource-registry.js";
import { config } from "../config.js";
import { loadReleasedClaims } from "../identity/released-claims.js";

// §1.9: 15 minutes, or 5 if the granted scopes include a shortLived scope
// from the registry (currently just `admin`).
const DEFAULT_TTL_SECONDS = 15 * 60;
const SHORT_LIVED_TTL_SECONDS = 5 * 60;

/** The resource is not (or no longer) in the registry. The token endpoint turns
 * this into invalid_grant; nothing has been consumed when it is thrown. */
export class UnregisteredResourceError extends Error {
  constructor(resource: string) {
    super(`mintAccessToken: ${resource} is not a registered resource`);
    this.name = "UnregisteredResourceError";
  }
}

export interface MintAccessTokenParams {
  userId: string;
  clientId: string;
  resource: string;
  scopes: string[];
  /** Claim names the user consented to for this grant (already intersected with
   * the registry's current releaseClaims by the caller). Empty releases none. */
  releaseClaims: string[];
  /** RFC 8693 §4.1 actor: emitted as `act: { sub }`. Only the exchange sets this. */
  actor?: { sub: string };
  /** Upper bound on the lifetime in seconds (e.g. the subject token's remaining
   * life); the token lives min(normal TTL, maxTtlSeconds). */
  maxTtlSeconds?: number;
}

export interface MintedAccessToken {
  accessToken: string;
  expiresIn: number;
  /** The scopes actually in the token: those requested that the resource still declares. */
  scopes: string[];
}

/** Mints an MCP access token per §5. Used by every grant (authorization code,
 * refresh, device code, token exchange). Token exchange additionally sets `act`
 * (the actor) and caps the lifetime via `maxTtlSeconds`. Returns the scopes
 * actually minted, which may be fewer than requested. */
export async function mintAccessToken(params: MintAccessTokenParams): Promise<MintedAccessToken> {
  // Requirement 2 (§1): exactly one audience, always a string. This is a
  // runtime guard, not just a type annotation — fail loudly rather than
  // silently mint a multi-audience or malformed token if this is ever
  // violated, regardless of what the caller's static types claimed.
  const audience: unknown = params.resource;
  if (Array.isArray(audience)) {
    throw new Error("mintAccessToken: aud must be a single string, got an array");
  }
  if (typeof audience !== "string" || audience.length === 0) {
    throw new Error("mintAccessToken: aud must be a non-empty string");
  }

  // Defence in depth: authorize/device already reject unregistered resources,
  // but never sign a token for an audience this proxy doesn't know.
  const resourceServer = lookupResourceServer(params.resource);
  if (!resourceServer) {
    throw new UnregisteredResourceError(params.resource);
  }
  // Only what the server still declares: a scope dropped since consent is not
  // minted. (offline_access is not a server scope; callers strip it before
  // minting, and it would be dropped here too.)
  const declared = new Set(resourceServer.scopes.map((s) => s.name));
  const scopes = params.scopes.filter((scope) => declared.has(scope));
  const isShortLived = scopes.some(
    (scope) => resourceServer.scopes.find((s) => s.name === scope)?.shortLived === true
  );
  const normalTtl = isShortLived ? SHORT_LIVED_TTL_SECONDS : DEFAULT_TTL_SECONDS;
  const { maxTtlSeconds } = params;
  if (maxTtlSeconds !== undefined && !(Number.isFinite(maxTtlSeconds) && maxTtlSeconds > 0)) {
    throw new Error("mintAccessToken: maxTtlSeconds must be a positive finite number");
  }
  const expiresIn = maxTtlSeconds === undefined ? normalTtl : Math.min(normalTtl, maxTtlSeconds);

  // Upstream identity claims the user consented to for this grant. Spread first, so
  // the protocol claims below always win (reserved names are also rejected at
  // registry load and in selectReleasedClaims; `act` is on that list, so released
  // claims can never carry one).
  const released = await loadReleasedClaims(params.userId, params.releaseClaims);

  const accessToken = await signJwt(
    {
      ...released,
      iss: config.issuerUrl,
      sub: params.userId,
      aud: audience,
      client_id: params.clientId,
      scope: scopes.join(" "),
      jti: randomUUID(),
      // After the spread, so nothing released can forge or override the actor.
      ...(params.actor && { act: { sub: params.actor.sub } }),
    },
    expiresIn
  );

  return { accessToken, expiresIn, scopes };
}
