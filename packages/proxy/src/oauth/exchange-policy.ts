import { prisma } from "../db.js";
import { writeAudit } from "../admin/audit.js";
import { isCanonicalClientIdUrl } from "../clients/cimd.js";
import { isDelegableScope } from "../delegable-scope.js";
import { lookupResourceServer } from "../resource-registry.js";
import { prismaErrorCode } from "../resource-servers/service.js";
import type { ExchangePolicy, Prisma } from "../generated/prisma/client.js";

export class ExchangePolicyError extends Error {}

/**
 * Checks an operator's token-exchange policy before it is stored: both
 * resources registered and distinct, and every scope declared by the target,
 * unique, and not short-lived or fresh-sign-in. Step-up scopes are never
 * delegable (the registry already folds stepUp and freshSignIn into shortLived).
 */
export function validatePolicyInput(actorResource: string, targetResource: string, scopes: readonly string[]): void {
  if (!lookupResourceServer(actorResource)) {
    throw new ExchangePolicyError(`The actor resource ${actorResource} is not a registered resource server.`);
  }
  const target = lookupResourceServer(targetResource);
  if (!target) {
    throw new ExchangePolicyError(`The target resource ${targetResource} is not a registered resource server.`);
  }
  if (actorResource === targetResource) {
    throw new ExchangePolicyError("The actor and target resources must differ.");
  }
  if (scopes.length === 0) {
    throw new ExchangePolicyError("At least one scope is required.");
  }
  const seen = new Set<string>();
  for (const name of scopes) {
    if (seen.has(name)) throw new ExchangePolicyError(`Scope "${name}" is listed more than once.`);
    seen.add(name);
    const declared = target.scopes.find((s) => s.name === name);
    if (!declared) {
      throw new ExchangePolicyError(`Scope "${name}" is not declared by ${targetResource}.`);
    }
    if (!isDelegableScope(declared)) {
      throw new ExchangePolicyError(`Scope "${name}" is short-lived or needs a fresh sign-in, so it cannot be delegated.`);
    }
  }
}

export async function policiesForActor(actorResource: string) {
  return prisma.exchangePolicy.findMany({ where: { actorResource }, orderBy: { targetResource: "asc" } });
}

export async function findPolicy(actorResource: string, targetResource: string) {
  return prisma.exchangePolicy.findUnique({ where: { actorResource_targetResource: { actorResource, targetResource } } });
}

export interface PolicyInput {
  actorResource: string;
  targetResource: string;
  actorClientId: string;
  scopes: string[];
}

/** The actor is a CIMD client, so its id must be the canonical https URL: any other spelling would never match the client presenting the token. */
function validateActorClientId(actorClientId: string): void {
  if (!isCanonicalClientIdUrl(actorClientId)) {
    throw new ExchangePolicyError("The actor client id must be an https URL in canonical form (no fragment, credentials or trailing dot, and a path).");
  }
}

const snapshotOf = (p: PolicyInput) => ({ actorClientId: p.actorClientId, actorResource: p.actorResource, targetResource: p.targetResource, scopes: p.scopes });
const auditTargetOf = (p: Pick<PolicyInput, "actorResource" | "targetResource">) => `${p.actorResource} -> ${p.targetResource}`;

export async function findPolicyById(id: string): Promise<ExchangePolicy | null> {
  return prisma.exchangePolicy.findUnique({ where: { id } });
}

/** Stores a new policy and its audit row. A second policy for the same actor and target is refused. */
export async function createPolicy(input: PolicyInput, actor: string): Promise<ExchangePolicy> {
  validatePolicyInput(input.actorResource, input.targetResource, input.scopes);
  validateActorClientId(input.actorClientId);
  try {
    return await prisma.$transaction(async (tx) => {
      const row = await tx.exchangePolicy.create({ data: { ...snapshotOf(input), createdBy: actor } });
      await writeAudit(tx, { actor, action: "exchange_policy.create", target: auditTargetOf(input), after: snapshotOf(input) });
      return row;
    });
  } catch (err) {
    // The unique (actorResource, targetResource) index: P2002 is Prisma's unique-constraint code.
    if (prismaErrorCode(err) === "P2002") {
      throw new ExchangePolicyError("A policy already exists for this actor and target. Edit or remove it instead.");
    }
    throw err;
  }
}

// Users consented to one specific actor and scope set. A changed or removed
// policy therefore needs fresh consent, and delete-then-re-add must not be a way
// around that, so both delete every delegation for the (actor, target) pair in
// the same transaction. Returns the count, for the audit row.
async function deleteDelegationsFor(tx: Prisma.TransactionClient, actorResource: string, targetResource: string): Promise<number> {
  const { count } = await tx.grantDelegation.deleteMany({ where: { targetResource, grant: { resource: actorResource } } });
  return count;
}

/** Replaces the actor client id and scopes of one policy; the actor and target
 * stay. Users' delegations for the pair are deleted: they must consent again. */
export async function updatePolicy(id: string, changes: { actorClientId: string; scopes: string[] }, actor: string): Promise<void> {
  validateActorClientId(changes.actorClientId);
  await prisma.$transaction(async (tx) => {
    const before = await tx.exchangePolicy.findUnique({ where: { id } });
    if (!before) throw new ExchangePolicyError("That policy no longer exists.");
    const after: PolicyInput = { actorResource: before.actorResource, targetResource: before.targetResource, ...changes };
    validatePolicyInput(after.actorResource, after.targetResource, after.scopes);
    // updateMany, not update: a concurrent delete is a count of 0, not a Prisma P2025.
    const { count } = await tx.exchangePolicy.updateMany({ where: { id }, data: { actorClientId: after.actorClientId, scopes: after.scopes } });
    if (count === 0) throw new ExchangePolicyError("That policy no longer exists.");
    const delegationsDeleted = await deleteDelegationsFor(tx, after.actorResource, after.targetResource);
    await writeAudit(tx, { actor, action: "exchange_policy.update", target: auditTargetOf(after), before: snapshotOf(before), after: { ...snapshotOf(after), delegationsDeleted } });
  });
}

/** Deletes the policy and users' delegations for the pair (they must consent again if a policy is re-added). */
export async function deletePolicy(id: string, actor: string): Promise<void> {
  await prisma.$transaction(async (tx) => {
    const before = await tx.exchangePolicy.findUnique({ where: { id } });
    if (!before) throw new ExchangePolicyError("That policy no longer exists.");
    const { count } = await tx.exchangePolicy.deleteMany({ where: { id } });
    if (count === 0) throw new ExchangePolicyError("That policy no longer exists.");
    const delegationsDeleted = await deleteDelegationsFor(tx, before.actorResource, before.targetResource);
    await writeAudit(tx, { actor, action: "exchange_policy.delete", target: auditTargetOf(before), before: snapshotOf(before), after: { delegationsDeleted } });
  });
}
