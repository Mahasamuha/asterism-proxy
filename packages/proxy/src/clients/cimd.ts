import type { IncomingHttpHeaders } from "node:http";
import { prisma } from "../db.js";
import { createLogger } from "../logger.js";
import { safeFetchJson, SafeFetchError } from "./safe-fetch.js";
import { assignTrustLevel, isDenylisted } from "./trust-policy.js";
import { incrementCounter, recordDuration } from "../metrics.js";
import { Prisma } from "../generated/prisma/client.js";
import type { OauthClient } from "../generated/prisma/client.js";

const log = createLogger("cimd");

const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000;
// Floor on any explicit non-zero max-age. (no-store, no-cache and max-age=0 are
// handled separately and expire immediately.)
const MIN_TTL_MS = 5 * 60 * 1000;
// CIMD documents are small; anything bigger is not a metadata document.
const MAX_DOCUMENT_BYTES = 5 * 1024;
// A redirect response is rejected outright: the document must be served from
// the client_id URL itself, not from wherever that URL points.
const CIMD_MAX_REDIRECTS = 0;
// A fetch refused by the per-host rate limit or the global concurrency cap may
// be served from an existing row that expired no longer ago than this (an
// attacker can otherwise exhaust the budget for a no-store client's host and
// deny it to real users). Measured from expiry, not from the fetch: a refetch
// only happens once the row has expired, so a window from fetchedAt would
// never be open for a client with a long TTL.
const STALE_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const CLIENT_ID_URL_MAX_LENGTH = 2000;
const CLIENT_NAME_MAX_LENGTH = 200;
// Same rule as UNSAFE_TEXT in resource-servers/metadata.ts: the name is shown at
// consent, and control, format (bidi override, zero-width) and line or paragraph
// separator characters could hide or reorder what it appears to say.
const UNSAFE_TEXT = /[\p{Cc}\p{Cf}\u2028\u2029]/u;

export const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";
export const TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";

// Grant types this server can actually issue; anything else in a document is
// meaningless here and is dropped.
const SUPPORTED_GRANT_TYPES: readonly string[] = [
  "authorization_code",
  "refresh_token",
  DEVICE_GRANT_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
];

/** Whether the client's stored metadata declares the grant type. */
export function clientDeclaresGrantType(client: OauthClient, grantType: string): boolean {
  const grantTypes = (client.metadata as { grant_types?: unknown } | null)?.grant_types;
  return Array.isArray(grantTypes) && grantTypes.includes(grantType);
}

export const DEFAULT_GRANT_TYPES: readonly string[] = ["authorization_code", "refresh_token"];

// Schemes that must never appear as a redirect target. A registered
// javascript:/vbscript:/data:/blob:/file: URI would still be handed back to the
// browser as a redirect on authorize.
const FORBIDDEN_REDIRECT_SCHEMES = new Set(["javascript:", "vbscript:", "data:", "blob:", "file:"]);

/**
 * The one rule set for a client's display name, shared by CIMD documents and
 * operator-registered clients: non-empty after trimming, at most 200 characters
 * after trimming, and no control, format or line-separator characters. Returns
 * a message describing the first problem, or null when the name is acceptable.
 */
export function clientNameProblem(name: string, label = "client_name"): string | null {
  const trimmed = name.trim();
  if (trimmed === "" || trimmed.length > CLIENT_NAME_MAX_LENGTH) {
    return `${label} is required and must be a non-empty string of at most ${CLIENT_NAME_MAX_LENGTH} characters`;
  }
  if (UNSAFE_TEXT.test(name)) return `${label} must not contain control, format or line-separator characters`;
  return null;
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/** Prefix of the inert placeholder redirect URIs internal flows (self-login,
 * device) store in AuthorizationRequest.redirectUri. No client may use one. */
const RESERVED_REDIRECT_PREFIX = "urn:mcp-auth:";

export function hasReservedRedirectPrefix(uri: string): boolean {
  return uri.startsWith(RESERVED_REDIRECT_PREFIX);
}

/** Forms a redirect_uri must not take, judged on the raw string because URL
 * parsing hides both: userinfo ("http://evil@127.0.0.1/cb" looks like one host
 * and is another to a human), and dot-segments, which URL normalisation
 * silently collapses so "/x/../cb" would match a registered "/cb" (also
 * encoded as %2e, with encoded or backslash separators). */
export function hasAmbiguousRedirectForm(uri: string): boolean {
  const authority = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)/i.exec(uri)?.[1];
  if (authority !== undefined && authority.includes("@")) return true;
  const path = uri.replace(/[?#].*$/s, "").replace(/%2e/gi, ".").replace(/%(?:2f|5c)/gi, "/");
  return path.split(/[/\\]/).some((segment) => segment === "." || segment === "..");
}

/**
 * Whether a redirect URI may be registered, for a CIMD document (validateDocument
 * drops entries that fail) or an operator-registered static client (which layers
 * a stricter check on top). It must parse, carry no fragment (RFC 6749 §3.1.2),
 * not use a script/data/blob/file scheme, use http only on loopback, and not be
 * a form /oauth/authorize refuses outright (reserved "urn:mcp-auth:" prefix,
 * userinfo, dot-segments), since such a URI could never be used to sign in.
 * https and custom (native-app) schemes are allowed.
 */
export function isAllowedRedirectUri(uri: unknown): uri is string {
  if (typeof uri !== "string") return false;
  if (hasReservedRedirectPrefix(uri) || hasAmbiguousRedirectForm(uri)) return false;
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  // parsed.hash is "" for a bare trailing "#", so check the raw string too.
  if (parsed.hash !== "" || uri.includes("#")) return false;
  if (FORBIDDEN_REDIRECT_SCHEMES.has(parsed.protocol)) return false;
  if (parsed.protocol === "http:") return isLoopbackHost(parsed.hostname);
  return true;
}

/**
 * Stricter than isAllowedRedirectUri, for operator-registered clients: https, or
 * http on a loopback host. No custom schemes: any local app can claim one, and a
 * static client is allowlisted, so consent shows no "unverified" warning.
 */
export function isHttpsOrLoopbackRedirectUri(uri: unknown): uri is string {
  if (!isAllowedRedirectUri(uri)) return false;
  const protocol = new URL(uri).protocol;
  return protocol === "https:" || protocol === "http:";
}

/**
 * True when the requested redirect_uri matches a registered one. Matching is
 * exact except for http: loopback URIs, where the port is ignored (RFC 8252
 * §7.3) since native apps bind an ephemeral port. `localhost` and `127.0.0.1`
 * are distinct hosts. This is the one deliberate exception to PLAN §1.6's
 * exact-match rule.
 */
export function isRegisteredRedirectUri(registered: string[], requested: string): boolean {
  if (registered.includes(requested)) return true;
  let req: URL;
  try {
    req = new URL(requested);
  } catch {
    return false;
  }
  if (req.protocol !== "http:" || !isLoopbackHost(req.hostname)) return false;
  return registered.some((r) => {
    try {
      const reg = new URL(r);
      return (
        reg.protocol === "http:" &&
        isLoopbackHost(reg.hostname) &&
        reg.hostname === req.hostname &&
        reg.pathname === req.pathname &&
        reg.search === req.search
      );
    } catch {
      return false;
    }
  });
}

export interface ClientMetadataDocument {
  client_id: string;
  client_name: string;
  logo_uri?: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: string;
  jwks_uri?: string;
}

export class CimdValidationError extends Error {}

/**
 * Whether a client_id is an acceptable CIMD URL: https, no userinfo, no
 * fragment, a real path (not "/"), no dot-segments, no trailing-dot host, at
 * most 2000 characters, and already in canonical
 * form. The `href === id` comparison is what makes this exact — the WHATWG
 * parser normalizes case, default ports, dot-segments and the like, so any id
 * that isn't already in that form would otherwise name the same document under
 * several spellings, each its own cache row and consent identity.
 */
export function isCanonicalClientIdUrl(clientId: string): boolean {
  if (clientId.length > CLIENT_ID_URL_MAX_LENGTH) return false;
  let url: URL;
  try {
    url = new URL(clientId);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  if (url.username !== "" || url.password !== "") return false;
  // url.hash is "" for a bare trailing "#", so check the raw string too.
  if (url.hash !== "" || clientId.includes("#")) return false;
  // "example.com." is the same host as "example.com" but a different client_id
  // string, so it would be a second cache row and consent identity.
  if (url.hostname.endsWith(".")) return false;
  if (url.pathname === "" || url.pathname === "/") return false;
  // new URL() already resolves literal dot-segments (which the href check below
  // would catch), but percent-encoded ones (%2e) survive it, so check segments.
  if (url.pathname.split("/").some((seg) => /^(?:\.|%2e){1,2}$/i.test(seg))) return false;
  return url.href === clientId;
}

/** Whether a document's grant_types, after dropping unsupported entries, is exactly [token-exchange]. */
function declaresExchangeOnly(grantTypesField: unknown): boolean {
  if (!Array.isArray(grantTypesField)) return false;
  const supported = grantTypesField.filter((g): g is string => typeof g === "string" && SUPPORTED_GRANT_TYPES.includes(g));
  return supported.length > 0 && supported.every((g) => g === TOKEN_EXCHANGE_GRANT_TYPE);
}

/**
 * Validates a fetched document against §T9's rules. `fetchedFromUrl` is the
 * clientId we looked up. CIMD fetches don't follow redirects, so the document
 * can only have come from that exact URL.
 */
export function validateDocument(fetchedFromUrl: string, raw: unknown): ClientMetadataDocument {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new CimdValidationError("Document is not a JSON object");
  }
  const doc = raw as Record<string, unknown>;

  if (doc["client_id"] !== fetchedFromUrl) {
    throw new CimdValidationError(
      `client_id in document (${JSON.stringify(doc["client_id"])}) does not exactly equal the fetch URL (${fetchedFromUrl})`
    );
  }

  const clientName = doc["client_name"];
  if (typeof clientName !== "string") {
    throw new CimdValidationError(clientNameProblem("") ?? "client_name is required");
  }
  const nameProblem = clientNameProblem(clientName);
  if (nameProblem !== null) throw new CimdValidationError(nameProblem);

  // A CIMD client is public or private_key_jwt; a shared secret in a public
  // document is never valid.
  if ("client_secret" in doc || "client_secret_expires_at" in doc) {
    throw new CimdValidationError("Document must not contain client secrets");
  }

  // A token-exchange-only client (an actor that never sends a user through
  // /oauth/authorize) declares exactly that grant type, so it has no use for
  // redirect_uris or response_types. Every other shape, including one that mixes
  // token exchange with authorization_code, keeps the rules below.
  const exchangeOnly = declaresExchangeOnly(doc["grant_types"]);
  if (exchangeOnly && doc["token_endpoint_auth_method"] !== "private_key_jwt") {
    throw new CimdValidationError(
      'a token-exchange client must set token_endpoint_auth_method to "private_key_jwt"; a public client cannot be an actor'
    );
  }

  let redirectUris: string[] = [];
  let responseTypes: unknown = [];
  let grantTypes: string[];
  if (exchangeOnly) {
    // redirect_uris must be absent or empty: with no redirect flow, a listed URI
    // can only be a mistake or an attempt to make /oauth/authorize usable.
    const rawUris = doc["redirect_uris"];
    if (rawUris !== undefined && !(Array.isArray(rawUris) && rawUris.length === 0)) {
      throw new CimdValidationError("redirect_uris must be omitted for a token-exchange-only client");
    }
    const rawTypes = doc["response_types"];
    if (rawTypes !== undefined && !(Array.isArray(rawTypes) && rawTypes.length === 0)) {
      throw new CimdValidationError("response_types must be omitted or empty for a token-exchange-only client");
    }
    grantTypes = [TOKEN_EXCHANGE_GRANT_TYPE];
  } else {
    const rawRedirectUris = doc["redirect_uris"];
    if (!Array.isArray(rawRedirectUris) || rawRedirectUris.length === 0) {
      throw new CimdValidationError("redirect_uris must be a non-empty array");
    }
    // Disallowed entries are dropped rather than failing the whole document, so a
    // client listing extra URIs still works for the ones this server permits.
    redirectUris = rawRedirectUris.filter(isAllowedRedirectUri);
    if (redirectUris.length === 0) {
      throw new CimdValidationError("none of the redirect_uris are allowed");
    }

    // This AS only ever issues authorization codes (§1) — response_types must
    // declare "code", and grant_types must be consistent with that.
    const responseTypesField = doc["response_types"];
    responseTypes = responseTypesField === undefined ? ["code"] : responseTypesField;
    if (!Array.isArray(responseTypes) || !responseTypes.includes("code")) {
      throw new CimdValidationError('response_types must include "code" — this server only supports the authorization code flow');
    }

    const grantTypesField = doc["grant_types"];
    // Unsupported grant types are dropped; absent means the default pair.
    const parsedGrantTypes =
      grantTypesField === undefined
        ? [...DEFAULT_GRANT_TYPES]
        : Array.isArray(grantTypesField)
          ? grantTypesField.filter((g): g is string => typeof g === "string" && SUPPORTED_GRANT_TYPES.includes(g))
          : null;
    if (!parsedGrantTypes || !parsedGrantTypes.includes("authorization_code")) {
      throw new CimdValidationError('grant_types must include "authorization_code" when response_types includes "code"');
    }
    grantTypes = parsedGrantTypes;
  }

  const authMethodField = doc["token_endpoint_auth_method"];
  const authMethod = authMethodField === undefined ? "none" : authMethodField;
  if (authMethod !== "none" && authMethod !== "private_key_jwt") {
    throw new CimdValidationError(`token_endpoint_auth_method must be "none" or "private_key_jwt", got ${JSON.stringify(authMethod)}`);
  }

  let jwksUri: string | undefined;
  if (authMethod === "private_key_jwt") {
    const jwksUriField = doc["jwks_uri"];
    if (typeof jwksUriField !== "string") {
      throw new CimdValidationError("jwks_uri is required when token_endpoint_auth_method is private_key_jwt");
    }
    let parsed: URL;
    try {
      parsed = new URL(jwksUriField);
    } catch {
      throw new CimdValidationError(`jwks_uri is not a valid URL: ${jwksUriField}`);
    }
    if (parsed.protocol !== "https:") {
      throw new CimdValidationError("jwks_uri must be an https:// URL");
    }
    jwksUri = jwksUriField;
  }

  return {
    client_id: fetchedFromUrl,
    client_name: clientName.trim(),
    logo_uri: typeof doc["logo_uri"] === "string" ? doc["logo_uri"] : undefined,
    redirect_uris: redirectUris,
    grant_types: grantTypes,
    response_types: responseTypes as string[],
    token_endpoint_auth_method: authMethod,
    jwks_uri: jwksUri,
  };
}

/**
 * Cache lifetime from Cache-Control, in ms. no-store, no-cache and max-age=0
 * mean 0 (re-fetch on every authorization); other max-age values are clamped to
 * [5 minutes, 24h]; absent or unparseable means the 24h default (PLAN T9).
 * `private` needs no handling — this is a server-side cache of a public
 * document for one AS, so it's treated like any other max-age.
 */
export function cacheLifetimeMs(cacheControl: string | string[] | undefined): number {
  const value = Array.isArray(cacheControl) ? cacheControl.join(",") : cacheControl;
  if (!value) return DEFAULT_TTL_MS;
  const directives = value.toLowerCase().split(",").map((s) => s.trim());
  if (directives.includes("no-store") || directives.includes("no-cache")) return 0;
  const maxAge = directives.find((s) => s.startsWith("max-age="));
  if (!maxAge) return DEFAULT_TTL_MS;
  const raw = maxAge.slice("max-age=".length);
  // Only a non-negative integer counts; "max-age=" (empty) is not "max-age=0".
  if (!/^\d+$/.test(raw)) return DEFAULT_TTL_MS;
  const seconds = Number(raw);
  if (seconds === 0) return 0;
  return Math.min(Math.max(seconds * 1000, MIN_TTL_MS), DEFAULT_TTL_MS);
}

/**
 * Expiry for a fetched document, from cacheLifetimeMs. A zero lifetime returns
 * "now" rather than skipping the upsert. expiresAt is NULL only for DCR and static
 * rows (never expire), so it can't mean "uncached" here, and resolveClient's cache
 * check is a strict `expiresAt > now`, so a row expiring now is never served
 * from cache. Still upserting keeps the one code path that returns a real
 * OauthClient (and its trust level) and overwrites any stale row; the cleanup
 * job (T20) reaps it.
 */
export function computeExpiresAt(headers: IncomingHttpHeaders): Date {
  return new Date(Date.now() + cacheLifetimeMs(headers["cache-control"]));
}

/**
 * Resolves a client_id to its metadata, per T9:
 *   0. A denylisted client_id (T11) is rejected outright — checked first so
 *      it overrides even an already-cached row from before it was denylisted.
 *   1. An unexpired cached OauthClient row short-circuits everything below.
 *      Its trust level is still re-assigned on every cache hit (cheap — the
 *      lastSeenAt bump already writes the row) so an allowlist change takes
 *      effect immediately rather than waiting for the cache to expire.
 *   2. Anything that isn't a canonical https CIMD URL (see
 *      isCanonicalClientIdUrl) is DCR- or static-only — no CIMD fetch is
 *      attempted, and step 1 already covers a client that's actually
 *      registered (T10's /oauth/register or the admin static-client form
 *      creates that row).
 *   3. Fetch + validate the document via the SSRF-safe fetcher (T8), with no
 *      redirects and a 5 KB cap.
 *   4. Assign a trust level (T11) and upsert with an expiry derived from
 *      Cache-Control, clamped to 5 minutes..24h; no-store, no-cache and max-age=0 expire immediately.
 *
 * Returns null on any failure — the caller (T12) renders an error page
 * rather than redirecting, since the client isn't trusted yet.
 */
export async function resolveClient(clientId: string): Promise<OauthClient | null> {
  if (await isDenylisted(clientId)) {
    log.warn({ clientId }, "Client rejected: denylisted");
    return null;
  }

  const cached = await prisma.oauthClient.findUnique({ where: { clientId } });
  if (cached && (cached.expiresAt === null || cached.expiresAt > new Date())) {
    try {
      return await prisma.oauthClient.update({
        where: { clientId },
        data: { lastSeenAt: new Date(), trustLevel: assignTrustLevel(clientId, cached.source) },
      });
    } catch (err) {
      // The cleanup job can delete the row between the read and this update
      // (P2025). The cache entry is gone, so carry on as a cache miss.
      if (!(err instanceof Prisma.PrismaClientKnownRequestError) || err.code !== "P2025") throw err;
      log.info({ clientId }, "Cached client row vanished mid-resolve; treating as a cache miss");
    }
  }

  if (!isCanonicalClientIdUrl(clientId)) return null;

  // Singleflight: concurrent resolutions of one client_id share a single fetch.
  const existing = inflightResolutions.get(clientId);
  if (existing) return existing;
  const resolution = fetchAndStore(clientId, cached).finally(() => inflightResolutions.delete(clientId));
  inflightResolutions.set(clientId, resolution);
  return resolution;
}

const inflightResolutions = new Map<string, Promise<OauthClient | null>>();

async function fetchAndStore(clientId: string, cached: OauthClient | null): Promise<OauthClient | null> {
  let headers: IncomingHttpHeaders = {};
  let raw: unknown;
  const fetchStarted = Date.now();
  try {
    raw = await safeFetchJson(clientId, {
      maxBytes: MAX_DOCUMENT_BYTES,
      maxRedirects: CIMD_MAX_REDIRECTS,
      allowedPorts: [443],
      onHeaders: (h) => {
        headers = h;
      },
    });
    recordDuration("cimd_fetch_duration_ms", { outcome: "success" }, Date.now() - fetchStarted);
    incrementCounter("cimd_fetch_total", { outcome: "success" });
  } catch (err) {
    recordDuration("cimd_fetch_duration_ms", { outcome: "failure" }, Date.now() - fetchStarted);
    incrementCounter("cimd_fetch_total", { outcome: "failure" });
    log.warn({ clientId, err }, "CIMD fetch failed");
    if (
      err instanceof SafeFetchError &&
      (err.reason === "rate_limited" || err.reason === "busy") &&
      cached?.expiresAt &&
      Date.now() - cached.expiresAt.getTime() <= STALE_MAX_AGE_MS
    ) {
      log.warn({ clientId, reason: err.reason, expiresAt: cached.expiresAt }, "Serving stale CIMD client row because the refetch was refused");
      incrementCounter("cimd_stale_served_total", { reason: err.reason });
      return { ...cached, trustLevel: assignTrustLevel(clientId, cached.source) };
    }
    return null;
  }

  let document: ClientMetadataDocument;
  try {
    document = validateDocument(clientId, raw);
  } catch (err) {
    log.warn({ clientId, err }, "CIMD document failed validation");
    return null;
  }

  const trustLevel = assignTrustLevel(clientId, "cimd");
  const expiresAt = computeExpiresAt(headers);

  const record = await prisma.oauthClient.upsert({
    where: { clientId },
    create: {
      clientId,
      source: "cimd",
      metadata: document as unknown as Prisma.InputJsonObject,
      trustLevel,
      expiresAt,
    },
    update: {
      metadata: document as unknown as Prisma.InputJsonObject,
      trustLevel,
      expiresAt,
      fetchedAt: new Date(),
      lastSeenAt: new Date(),
    },
  });

  log.info({ clientId, trustLevel }, "CIMD client resolved");
  return record;
}
