import { isDelegableScope } from "../delegable-scope.js";
import { lookupResourceServer } from "../resource-registry.js";
import { groupsSatisfy, loadUserGroups } from "../identity/released-claims.js";
import { policiesForActor } from "./exchange-policy.js";
import type { Prisma } from "../generated/prisma/client.js";

/** What the consent page listed for one target, pinned on the
 * AuthorizationRequest (`shownDelegations`, a Json column) so approving records
 * exactly that. */
export interface ShownDelegation {
  targetResource: string;
  scopes: string[];
  releasedClaims: string[];
}

/** A target the actor may reach on this user's behalf right now, with what the
 * consent page needs to describe it. */
export interface DelegableTarget extends ShownDelegation {
  name: string;
  scopeDescriptions: Array<{ name: string; description: string }>;
}

const isStringArray = (value: unknown): value is string[] => Array.isArray(value) && value.every((v) => typeof v === "string");

/** Reads `shownDelegations` back from its Json column. The column is only ever
 * written by the consent GET, but nothing in the database enforces its shape,
 * so anything unexpected means "nothing was shown" rather than a partial guess:
 * recording nothing is the safe failure. */
export function parseShownDelegations(value: unknown): ShownDelegation[] {
  if (!Array.isArray(value)) return [];
  const parsed: ShownDelegation[] = [];
  for (const item of value) {
    if (typeof item !== "object" || item === null) return [];
    const { targetResource, scopes, releasedClaims } = item as Record<string, unknown>;
    if (typeof targetResource !== "string" || !isStringArray(scopes) || !isStringArray(releasedClaims)) return [];
    parsed.push({ targetResource, scopes, releasedClaims });
  }
  return parsed;
}

/** The operator's policy for `actorResource`, narrowed to what this user may
 * delegate now: the target must still be registered, and each scope still
 * declared, not short-lived or fresh-sign-in, and open to the user's groups.
 * Targets left with no scopes are dropped. Used for both the consent GET (what
 * to list) and POST (what is still allowed by the time of approval). */
export async function delegableTargets(actorResource: string, userId: string): Promise<DelegableTarget[]> {
  const policies = await policiesForActor(actorResource);
  let groups: string[] | null = null;
  const targets: DelegableTarget[] = [];
  for (const policy of policies) {
    const target = lookupResourceServer(policy.targetResource);
    if (!target) continue;
    const scopeDescriptions: DelegableTarget["scopeDescriptions"] = [];
    for (const name of policy.scopes) {
      const scope = target.scopes.find((s) => s.name === name);
      if (!scope || !isDelegableScope(scope)) continue;
      // Groups are only loaded when a gated scope is actually in play.
      if (scope.requireGroups) groups ??= await loadUserGroups(userId);
      if (!groupsSatisfy(groups ?? [], scope.requireGroups)) continue;
      scopeDescriptions.push({ name, description: scope.description });
    }
    if (scopeDescriptions.length === 0) continue;
    targets.push({
      targetResource: policy.targetResource,
      name: target.name,
      scopes: scopeDescriptions.map((s) => s.name),
      releasedClaims: [...target.releaseClaims],
      scopeDescriptions,
    });
  }
  return targets;
}

/** Records the user's approval of the delegations the page showed, on grant
 * `grantId`, inside the approving transaction. Each shown target is intersected
 * with `allowed` (recomputed at approval time, since policy, registry or groups
 * may have changed since the GET) and accumulates onto any delegation already on
 * the grant, as grant scopes do. Targets not shown are left alone: if their
 * policy is gone they stay but are inert at exchange time. */
export async function recordDelegations(
  tx: Prisma.TransactionClient,
  grantId: string,
  shown: readonly ShownDelegation[],
  allowed: readonly DelegableTarget[]
): Promise<void> {
  const allowedByTarget = new Map(allowed.map((t) => [t.targetResource, t]));
  const existing = new Map((await tx.grantDelegation.findMany({ where: { grantId } })).map((d) => [d.targetResource, d]));
  for (const entry of shown) {
    const now = allowedByTarget.get(entry.targetResource);
    if (!now) continue;
    const scopes = entry.scopes.filter((s) => now.scopes.includes(s));
    if (scopes.length === 0) continue;
    const claims = entry.releasedClaims.filter((c) => now.releasedClaims.includes(c));
    const prior = existing.get(entry.targetResource);
    const mergedScopes = Array.from(new Set([...(prior?.scopes ?? []), ...scopes]));
    const mergedClaims = Array.from(new Set([...(prior?.releasedClaims ?? []), ...claims]));
    await tx.grantDelegation.upsert({
      where: { grantId_targetResource: { grantId, targetResource: entry.targetResource } },
      create: { grantId, targetResource: entry.targetResource, scopes: mergedScopes, releasedClaims: mergedClaims },
      update: { scopes: mergedScopes, releasedClaims: mergedClaims },
    });
  }
}
