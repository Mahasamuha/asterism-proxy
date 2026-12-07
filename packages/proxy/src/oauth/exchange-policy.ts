import { prisma } from "../db.js";
import { lookupResourceServer } from "../resource-registry.js";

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
    if (declared.shortLived || declared.freshSignIn) {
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
