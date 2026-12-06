import type { Prisma } from "../generated/prisma/client.js";

/**
 * Revokes every live grant matching `where` and the live refresh tokens of those
 * grants, in the caller's transaction. Already-revoked rows keep their original
 * revokedAt. Returns how many grants and tokens were actually changed. The one
 * place that knows a grant revocation also kills its refresh tokens (denylist,
 * user revoke, static-client removal, resource removal, user deactivation).
 */
export async function revokeGrantsWhere(
  tx: Prisma.TransactionClient,
  where: Prisma.GrantWhereInput,
  now: Date
): Promise<{ grants: number; tokens: number }> {
  const live = await tx.grant.findMany({ where: { ...where, revokedAt: null }, select: { id: true } });
  if (live.length === 0) return { grants: 0, tokens: 0 };
  const ids = live.map((g) => g.id);
  const g = await tx.grant.updateMany({ where: { id: { in: ids }, revokedAt: null }, data: { revokedAt: now } });
  const t = await tx.refreshToken.updateMany({ where: { grantId: { in: ids }, revokedAt: null }, data: { revokedAt: now } });
  return { grants: g.count, tokens: t.count };
}
