// Operator-registered OAuth clients: public clients an admin adds by hand for
// apps that take a manual client ID instead of fetching a CIMD document.
//
// Rows live in OauthClient with source "static" and expiresAt NULL, so
// resolveClient serves them from the table and the cleanup job never prunes
// them. The metadata has the same shape as a CimdDocument, so consent and token
// code read it unchanged. Every write runs in a transaction with an
// AdminAuditLog row. Nothing here ever touches a cimd or dcr row.
import { randomBytes } from "node:crypto";
import { prisma } from "../db.js";
import { writeAudit } from "../admin/audit.js";
import { revokeGrantsWhere } from "../oauth/revoke-grants.js";
import { clientNameProblem, DEFAULT_GRANT_TYPES, isAllowedRedirectUri, isHttpsOrLoopbackRedirectUri } from "./cimd.js";
import { assignTrustLevel } from "./trust-policy.js";
import type { OauthClient, Prisma } from "../generated/prisma/client.js";

/** A refusal the operator can act on; its message is safe to show. */
export class StaticClientError extends Error {}

export interface StaticClient {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  /** OauthClient.fetchedAt */
  createdAt: Date;
  lastSeenAt: Date;
  /** Grants with revokedAt null for this client. */
  liveGrants: number;
}

export interface StaticClientInput {
  clientName: string;
  redirectUris: string[];
}

export interface StaticClientRemovalPreview {
  client: StaticClient;
  grantsToRevoke: number;
  tokensToRevoke: number;
}

const MAX_REDIRECT_URIS = 10;

/** Splits a textarea value on newlines, trims, drops blanks. Pure; no validation. */
export function parseRedirectUris(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

/** Throws StaticClientError for any invalid input; otherwise returns the normalized form. */
function validateInput(input: StaticClientInput): StaticClientInput {
  const clientName = input.clientName.trim();
  const problem = clientNameProblem(clientName, "The client name");
  if (problem !== null) throw new StaticClientError(problem);
  for (const uri of input.redirectUris) {
    if (!isAllowedRedirectUri(uri)) {
      throw new StaticClientError(
        `Redirect URI "${uri}" is not allowed: it must be a valid URL with no fragment, no userinfo (user@) and no "." or ".." path segments, and must not start with urn:mcp-auth:.`
      );
    }
    if (!isHttpsOrLoopbackRedirectUri(uri)) {
      throw new StaticClientError(
        `Redirect URI "${uri}" is not allowed: use https://, or http:// on a loopback host (localhost, 127.0.0.1 or [::1]). Custom schemes are refused because any app on the device can claim them.`
      );
    }
    // Authorize compares redirect URIs as exact strings (OAuth 2.1), so storing a
    // rewritten form would stop matching what the client sends. Refuse a
    // non-canonical spelling instead and show the canonical one.
    const canonical = new URL(uri).href;
    if (canonical !== uri) {
      throw new StaticClientError(`Redirect URI "${uri}" is not in canonical form; enter it as "${canonical}", exactly as the client sends it.`);
    }
  }
  const redirectUris = [...new Set(input.redirectUris)];
  if (redirectUris.length === 0) throw new StaticClientError("At least one redirect URI is required.");
  if (redirectUris.length > MAX_REDIRECT_URIS) {
    throw new StaticClientError(`${redirectUris.length} redirect URIs given; the limit is ${MAX_REDIRECT_URIS}.`);
  }
  return { clientName, redirectUris };
}

function metadataFor(clientId: string, input: StaticClientInput): Prisma.InputJsonObject {
  return {
    client_id: clientId,
    client_name: input.clientName,
    redirect_uris: input.redirectUris,
    grant_types: [...DEFAULT_GRANT_TYPES],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  };
}

function toStaticClient(row: OauthClient, liveGrants: number): StaticClient {
  const meta = row.metadata as { client_name?: unknown; redirect_uris?: unknown };
  return {
    clientId: row.clientId,
    clientName: typeof meta.client_name === "string" ? meta.client_name : "",
    redirectUris: Array.isArray(meta.redirect_uris) ? meta.redirect_uris.filter((u): u is string => typeof u === "string") : [],
    createdAt: row.fetchedAt,
    lastSeenAt: row.lastSeenAt,
    liveGrants,
  };
}

const notFound = (clientId: string) => new StaticClientError(`No registered client "${clientId}".`);

async function liveGrantCounts(db: Prisma.TransactionClient | typeof prisma, clientIds: string[]): Promise<Map<string, number>> {
  const groups = await db.grant.groupBy({ by: ["clientId"], where: { clientId: { in: clientIds }, revokedAt: null }, _count: { _all: true } });
  return new Map(groups.map((g) => [g.clientId, g._count._all]));
}

export async function listStaticClients(): Promise<StaticClient[]> {
  const rows = await prisma.oauthClient.findMany({ where: { source: "static" }, orderBy: { fetchedAt: "desc" } });
  const counts = await liveGrantCounts(prisma, rows.map((r) => r.clientId));
  return rows.map((r) => toStaticClient(r, counts.get(r.clientId) ?? 0));
}

function findRow(db: Prisma.TransactionClient | typeof prisma, clientId: string): Promise<OauthClient | null> {
  return db.oauthClient.findFirst({ where: { clientId, source: "static" } });
}

export async function findStaticClient(clientId: string): Promise<StaticClient | null> {
  const row = await findRow(prisma, clientId);
  if (!row) return null;
  return toStaticClient(row, (await liveGrantCounts(prisma, [clientId])).get(clientId) ?? 0);
}

export async function createStaticClient(input: StaticClientInput, actor: string): Promise<StaticClient> {
  const valid = validateInput(input);
  const clientId = `static_${randomBytes(24).toString("base64url")}`;
  return prisma.$transaction(async (tx) => {
    const row = await tx.oauthClient.create({
      data: { clientId, source: "static", metadata: metadataFor(clientId, valid), trustLevel: assignTrustLevel(clientId, "static"), expiresAt: null },
    });
    await writeAudit(tx, { actor, action: "static-client.create", target: clientId, after: { clientName: valid.clientName, redirectUris: valid.redirectUris } });
    return toStaticClient(row, 0);
  });
}

/** Replaces the name and redirect URIs. Grants and tokens are left alone. */
export async function updateStaticClient(clientId: string, input: StaticClientInput, actor: string): Promise<void> {
  const valid = validateInput(input);
  await prisma.$transaction(async (tx) => {
    const before = await findRow(tx, clientId);
    if (!before) throw notFound(clientId);
    const was = toStaticClient(before, 0);
    // updateMany, not update: a concurrent remove between the read and here is a
    // count of 0 (not-found), not a Prisma P2025.
    const { count } = await tx.oauthClient.updateMany({ where: { clientId, source: "static" }, data: { metadata: metadataFor(clientId, valid) } });
    if (count === 0) throw notFound(clientId);
    await writeAudit(tx, {
      actor,
      action: "static-client.update",
      target: clientId,
      before: { clientName: was.clientName, redirectUris: was.redirectUris },
      after: { clientName: valid.clientName, redirectUris: valid.redirectUris },
    });
  });
}

export async function previewStaticClientRemoval(clientId: string): Promise<StaticClientRemovalPreview> {
  const client = await findStaticClient(clientId);
  if (!client) throw notFound(clientId);
  const grants = await prisma.grant.findMany({ where: { clientId, revokedAt: null }, select: { id: true } });
  const ids = grants.map((g) => g.id);
  const tokensToRevoke = ids.length === 0 ? 0 : await prisma.refreshToken.count({ where: { grantId: { in: ids }, revokedAt: null } });
  return { client, grantsToRevoke: ids.length, tokensToRevoke };
}

/** Deletes the client row, then revokes its live grants and their refresh tokens. */
export async function removeStaticClient(clientId: string, actor: string): Promise<{ clientName: string; grantsRevoked: number; tokensRevoked: number }> {
  return prisma.$transaction(async (tx) => {
    const row = await findRow(tx, clientId);
    if (!row) throw notFound(clientId);
    const before = toStaticClient(row, 0);
    // Delete first, so a concurrent remove loses here (count 0) and the window
    // for a grant approved mid-removal is as short as possible. Residual: a
    // consent that resolved the client before this delete can still commit a
    // grant after the revoke below. That grant is orphaned (the client no longer
    // resolves) but stays listed until the user revokes it.
    const { count } = await tx.oauthClient.deleteMany({ where: { clientId, source: "static" } });
    if (count === 0) throw notFound(clientId);
    const { grants, tokens } = await revokeGrantsWhere(tx, { clientId }, new Date());
    await writeAudit(tx, {
      actor,
      action: "static-client.remove",
      target: clientId,
      before: { clientName: before.clientName, redirectUris: before.redirectUris },
      after: { grantsRevoked: grants, tokensRevoked: tokens },
    });
    return { clientName: before.clientName, grantsRevoked: grants, tokensRevoked: tokens };
  });
}
