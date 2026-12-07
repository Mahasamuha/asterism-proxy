import type { Response } from "express";
import { prisma } from "../db.js";
import { createLogger } from "../logger.js";
import { incrementCounter } from "../metrics.js";
import { mintAccessToken, UnregisteredResourceError } from "../crypto/access-token.js";
import { AccessTokenVerificationError, verifyOwnAccessToken } from "../crypto/signing-keys.js";
import { permittedScopes } from "../crypto/refresh-token.js";
import { clientDeclaresGrantType, TOKEN_EXCHANGE_GRANT_TYPE } from "../clients/cimd.js";
import { grantClaimNames } from "../identity/released-claims.js";
import { isUserActive } from "../identity/user-status.js";
import { isDelegableScope } from "../delegable-scope.js";
import { isRegisteredResource, lookupResourceServer } from "../resource-registry.js";
import { stringField } from "../http-params.js";
import { authenticateClient, authMethodOf } from "./client-assertion.js";
import { findPolicy } from "./exchange-policy.js";
import { OAuthError } from "./oauth-error.js";

const log = createLogger("token-exchange");

/** RFC 8693 §3: the only token type this server exchanges, in and out. */
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

/** Exchanged tokens live at most this long, and never past the subject token. */
const EXCHANGE_MAX_TTL_SECONDS = 300;

/** A subject token with less than this left is refused. A token minted from it
 * would be capped to a few seconds, useless to the caller; the answer is
 * "subject token near expiry" so the Orrery module can turn it into a 401 and
 * make its own client refresh. Exactly this many seconds left is still accepted. */
const EXCHANGE_MIN_SUBJECT_TTL_SECONDS = 30;

// One description for "no policy" and "wrong actor": telling them apart would
// let a client probe which resources have exchange policies.
const NOT_PERMITTED = "This client may not exchange for that resource";

/** RFC 8693 token exchange: the authenticated client (a confidential
 * private_key_jwt client, i.e. a resource server's module) trades a user's
 * access token for one aimed at another resource, with itself as the actor.
 * Every refusal is a thrown OAuthError, counted here and answered by the
 * error boundary. */
export async function handleTokenExchangeGrant(body: Record<string, unknown>, res: Response): Promise<void> {
  try {
    await exchange(body, res);
  } catch (err) {
    if (err instanceof OAuthError) incrementCounter("token_exchange_total", { outcome: err.error });
    throw err;
  }
}

async function exchange(body: Record<string, unknown>, res: Response): Promise<void> {
  // 1. Parameters. Cheap and unauthenticated, so they come first.
  const subjectToken = stringField(body, "subject_token");
  if (!subjectToken) throw new OAuthError("invalid_request", "subject_token is required");
  if (stringField(body, "subject_token_type") !== ACCESS_TOKEN_TYPE) {
    throw new OAuthError("invalid_request", `subject_token_type must be ${ACCESS_TOKEN_TYPE}`);
  }
  const requestedType = body["requested_token_type"];
  if (requestedType !== undefined && requestedType !== ACCESS_TOKEN_TYPE) {
    throw new OAuthError("invalid_request", `requested_token_type must be ${ACCESS_TOKEN_TYPE}`);
  }
  if (body["actor_token"] !== undefined || body["actor_token_type"] !== undefined) {
    throw new OAuthError("invalid_request", "actor_token is not supported: the authenticated client is the actor");
  }
  const target = targetResource(body);
  const requestedScopes = stringField(body, "scope")?.split(" ").filter(Boolean);
  const clientId = stringField(body, "client_id");
  if (!clientId) throw new OAuthError("invalid_request", "client_id is required");

  // 2. Authenticate before any token or database work that reveals state.
  // Public clients can never be actors, whatever their metadata declares.
  const client = await authenticateClient(clientId, body);
  if (authMethodOf(client) !== "private_key_jwt") {
    throw new OAuthError("unauthorized_client", "Token exchange requires a client that authenticates with private_key_jwt");
  }
  if (!clientDeclaresGrantType(client, TOKEN_EXCHANGE_GRANT_TYPE)) {
    throw new OAuthError("unauthorized_client", "Client is not registered for the token-exchange grant");
  }
  // Only now: checked before authentication, an unknown target would let an
  // unauthenticated caller probe which resources are registered. Same
  // description as the policy refusal, so the two cannot be told apart.
  if (!isRegisteredResource(target)) throw new OAuthError("invalid_target", NOT_PERMITTED);

  // 3. The subject token. Nothing about why it failed goes back to the caller.
  let subject;
  try {
    subject = await verifyOwnAccessToken(subjectToken);
  } catch (err) {
    if (!(err instanceof AccessTokenVerificationError)) throw err;
    throw new OAuthError("invalid_grant", "subject_token is invalid or expired");
  }
  const sub = subject.sub!;
  const originalClientId = subject["client_id"] as string;
  const subjectResource = subject.aud as string;
  const subjectExp = subject.exp!;

  // 4. No delegation chains, and no exchanging a token about to die.
  if (subject["act"] !== undefined) throw new OAuthError("invalid_grant", "subject_token is already a delegated token");
  const now = Math.floor(Date.now() / 1000);
  if (subjectExp - now < EXCHANGE_MIN_SUBJECT_TTL_SECONDS) throw new OAuthError("invalid_grant", "subject token near expiry");

  // 5. Operator policy: the subject's resource may delegate to the target, to
  // this client. After authentication, so an unauthenticated caller learns
  // nothing about policies; one description for both failures.
  const policy = await findPolicy(subjectResource, target);
  if (!policy || policy.actorClientId !== client.clientId) throw new OAuthError("invalid_target", NOT_PERMITTED);

  // 6. The user's grant behind the subject token must still be live: a token
  // outlives a revoked grant by up to its TTL, but not through the exchange.
  const grant = await prisma.grant.findUnique({
    where: { userId_clientId_resource: { userId: sub, clientId: originalClientId, resource: subjectResource } },
  });
  if (!grant || grant.revokedAt !== null) throw new OAuthError("invalid_grant", "Grant has been revoked");
  if (!(await isUserActive(sub))) throw new OAuthError("invalid_grant", "User account is deactivated");

  // 7. The user's consent to delegating to this target.
  const delegation = await prisma.grantDelegation.findUnique({
    where: { grantId_targetResource: { grantId: grant.id, targetResource: target } },
  });
  if (!delegation) throw new OAuthError("invalid_grant", "consent required");

  // 8. Scopes: what the user consented to AND the operator allows AND the user
  // still qualifies for. The subject token's own scope is not consulted: it
  // was issued for the module's audience, not for the target. Delegability is
  // re-checked against the live registry: a scope marked step-up or fresh
  // sign-in after the user consented and the policy was written must stop
  // being exchangeable.
  const policyScopes = new Set(policy.scopes);
  const delegableNow = new Set(lookupResourceServer(target)?.scopes.filter(isDelegableScope).map((s) => s.name));
  const allowed = await permittedScopes(target, sub, delegation.scopes.filter((s) => policyScopes.has(s) && delegableNow.has(s)));
  let issued = allowed;
  if (requestedScopes) {
    if (!requestedScopes.every((s) => allowed.includes(s))) {
      throw new OAuthError("invalid_scope", "Requested scope exceeds what the user and operator allow");
    }
    issued = [...new Set(requestedScopes)];
  }
  if (issued.length === 0) throw new OAuthError("invalid_scope", "No scope is available for this exchange");

  // 9. Mint, capped by the subject token's remaining life so the exchange can
  // never extend a session.
  let minted;
  try {
    minted = await mintAccessToken({
      userId: sub,
      clientId: originalClientId,
      resource: target,
      scopes: issued,
      releaseClaims: grantClaimNames(target, delegation.releasedClaims),
      actor: { sub: client.clientId },
      maxTtlSeconds: Math.min(EXCHANGE_MAX_TTL_SECONDS, subjectExp - now),
    });
  } catch (err) {
    if (!(err instanceof UnregisteredResourceError)) throw err;
    throw new OAuthError("invalid_target", NOT_PERMITTED);
  }
  // mintAccessToken keeps only scopes the target still declares; if none
  // survive, the token is discarded rather than issued with no scope.
  if (minted.scopes.length === 0) throw new OAuthError("invalid_scope", "No scope is available for this exchange");

  incrementCounter("token_exchange_total", { outcome: "issued" });
  log.info({ userId: sub, actorClientId: client.clientId, clientId: originalClientId, resource: target }, "Issued exchanged access token");
  // No refresh token, ever: the caller re-exchanges from a fresh subject token.
  res.json({ access_token: minted.accessToken, issued_token_type: ACCESS_TOKEN_TYPE, token_type: "Bearer", expires_in: minted.expiresIn, scope: minted.scopes.join(" ") });
}

/** RFC 8707 `resource`, or RFC 8693 `audience` when absent. Read raw, not via
 * stringField: a repeated or object-valued value must be refused, not ignored. */
function targetResource(body: Record<string, unknown>): string {
  const resource = body["resource"];
  const audience = body["audience"];
  for (const value of [resource, audience]) {
    if (value !== undefined && typeof value !== "string") throw new OAuthError("invalid_request", "resource and audience must be single strings");
  }
  if (resource !== undefined && audience !== undefined && resource !== audience) {
    throw new OAuthError("invalid_request", "resource and audience differ");
  }
  const target = resource ?? audience;
  if (target === undefined) throw new OAuthError("invalid_request", "resource (or audience) is required");
  return target as string;
}
