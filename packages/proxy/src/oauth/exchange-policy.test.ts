import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../db.js", async () => ({ prisma: (await import("../test-helpers/oauth-harness.js")).createPrismaMock() }));
vi.mock("../resource-registry.js", async () => {
  const { fakeResourceRegistry, RESOURCE } = await import("../test-helpers/oauth-harness.js");
  const target = fakeResourceRegistry().lookupResourceServer(RESOURCE)!;
  const actor = { identifier: "https://module.example.test/mcp", name: "Module", releaseClaims: [], scopes: [] };
  return {
    lookupResourceServer: (id: string) => (id === target.identifier ? target : id === actor.identifier ? actor : undefined),
  };
});

import { RESOURCE } from "../test-helpers/oauth-harness.js";
import type { createPrismaMock } from "../test-helpers/oauth-harness.js";
import { prisma } from "../db.js";
import { createPolicy, deletePolicy, ExchangePolicyError, updatePolicy, validatePolicyInput } from "./exchange-policy.js";

const db = prisma as unknown as ReturnType<typeof createPrismaMock>;
const m = (model: string, method: string) => db[model]![method]!;

const ACTOR = "https://module.example.test/mcp";

describe("validatePolicyInput", () => {
  it("accepts a registered pair with declared, long-lived scopes", () => {
    expect(() => validatePolicyInput(ACTOR, RESOURCE, ["read", "write"])).not.toThrow();
  });

  it.each([
    ["an unregistered actor", "https://nope.example.test/mcp", RESOURCE, ["read"], /actor resource .* not a registered/],
    ["an unregistered target", ACTOR, "https://nope.example.test/mcp", ["read"], /target resource .* not a registered/],
    ["equal resources", RESOURCE, RESOURCE, ["read"], /must differ/],
    ["no scopes", ACTOR, RESOURCE, [], /At least one scope/],
    ["an undeclared scope", ACTOR, RESOURCE, ["delete"], /not declared/],
    ["a short-lived scope", ACTOR, RESOURCE, ["admin"], /cannot be delegated/],
    ["a fresh-sign-in scope", ACTOR, RESOURCE, ["root"], /cannot be delegated/],
    ["a duplicate scope", ACTOR, RESOURCE, ["read", "read"], /more than once/],
  ])("rejects %s", (_name, actor, target, scopes, message) => {
    expect(() => validatePolicyInput(actor, target, scopes)).toThrow(ExchangePolicyError);
    expect(() => validatePolicyInput(actor, target, scopes)).toThrow(message);
  });
});

describe("policy writes", () => {
  const CLIENT = "https://module.example.test/client.json";
  const input = { actorResource: ACTOR, targetResource: RESOURCE, actorClientId: CLIENT, scopes: ["read"] };
  const stored = { id: "p1", ...input, createdBy: "cli" };
  const auditOf = (action: string) => m("adminAuditLog", "create").mock.calls.map((c) => c[0].data).find((d) => d.action === action);

  beforeEach(() => db.reset());

  it("create stores the policy with the actor label and writes an audit row", async () => {
    m("exchangePolicy", "create").mockResolvedValue(stored);
    await createPolicy(input, "user:u1");
    expect(m("exchangePolicy", "create").mock.calls[0]![0].data).toEqual({ ...input, createdBy: "user:u1" });
    expect(auditOf("exchange_policy.create")).toMatchObject({ actor: "user:u1", target: `${ACTOR} -> ${RESOURCE}`, after: input });
  });

  it.each([
    ["a step-up scope", { scopes: ["admin"] }, /cannot be delegated/],
    ["an unregistered target", { targetResource: "https://nope.example.test/mcp" }, /not a registered/],
    ["an http actor client id", { actorClientId: "http://module.example.test/client.json" }, /canonical form/],
    ["a client id without a path", { actorClientId: "https://module.example.test" }, /canonical form/],
    ["a client id with a fragment", { actorClientId: "https://module.example.test/client.json#x" }, /canonical form/],
    ["a non-URL client id", { actorClientId: "static_abc" }, /canonical form/],
  ])("create refuses %s and writes nothing", async (_n, over, message) => {
    await expect(createPolicy({ ...input, ...over }, "cli")).rejects.toThrow(message);
    expect(m("exchangePolicy", "create")).not.toHaveBeenCalled();
    expect(m("adminAuditLog", "create")).not.toHaveBeenCalled();
  });

  it("create turns a unique-constraint violation into a friendly error", async () => {
    m("exchangePolicy", "create").mockRejectedValue(Object.assign(new Error("Unique constraint failed"), { code: "P2002" }));
    await expect(createPolicy(input, "cli")).rejects.toThrow(/already exists/);
    await expect(createPolicy(input, "cli")).rejects.toBeInstanceOf(ExchangePolicyError);
  });

  it("create lets other database errors through", async () => {
    m("exchangePolicy", "create").mockRejectedValue(new Error("connection lost"));
    await expect(createPolicy(input, "cli")).rejects.toThrow("connection lost");
  });

  it("update re-validates, changes scopes and client id, and audits before and after", async () => {
    m("exchangePolicy", "findUnique").mockResolvedValue(stored);
    m("exchangePolicy", "updateMany").mockResolvedValue({ count: 1 });
    m("grantDelegation", "deleteMany").mockResolvedValue({ count: 4 });
    await updatePolicy("p1", { actorClientId: "https://other.example.test/c.json", scopes: ["read", "write"] }, "user:u1");
    expect(m("exchangePolicy", "updateMany").mock.calls[0]![0]).toEqual({ where: { id: "p1" }, data: { actorClientId: "https://other.example.test/c.json", scopes: ["read", "write"] } });
    expect(auditOf("exchange_policy.update")).toMatchObject({ before: input, after: { ...input, actorClientId: "https://other.example.test/c.json", scopes: ["read", "write"], delegationsDeleted: 4 } });
    // Users consented to the old actor and scopes: every delegation for the pair goes.
    expect(m("grantDelegation", "deleteMany").mock.calls[0]![0]).toEqual({ where: { targetResource: RESOURCE, grant: { resource: ACTOR } } });
  });

  it("update refuses a step-up scope and a missing policy", async () => {
    m("exchangePolicy", "findUnique").mockResolvedValue(stored);
    await expect(updatePolicy("p1", { actorClientId: CLIENT, scopes: ["admin"] }, "cli")).rejects.toThrow(/cannot be delegated/);
    m("exchangePolicy", "findUnique").mockResolvedValue(null);
    await expect(updatePolicy("p1", { actorClientId: CLIENT, scopes: ["read"] }, "cli")).rejects.toThrow(/no longer exists/);
    expect(m("exchangePolicy", "updateMany")).not.toHaveBeenCalled();
    expect(m("adminAuditLog", "create")).not.toHaveBeenCalled();
  });

  it("delete removes the policy and the pair's delegations, and audits the before snapshot and the count", async () => {
    m("exchangePolicy", "findUnique").mockResolvedValue(stored);
    m("exchangePolicy", "deleteMany").mockResolvedValue({ count: 1 });
    m("grantDelegation", "deleteMany").mockResolvedValue({ count: 2 });
    await deletePolicy("p1", "user:u1");
    expect(m("exchangePolicy", "deleteMany").mock.calls[0]![0]).toEqual({ where: { id: "p1" } });
    expect(m("grantDelegation", "deleteMany").mock.calls[0]![0]).toEqual({ where: { targetResource: RESOURCE, grant: { resource: ACTOR } } });
    expect(auditOf("exchange_policy.delete")).toMatchObject({ before: input, after: { delegationsDeleted: 2 } });
  });

  it("delete of a vanished policy is an error and writes no audit row", async () => {
    m("exchangePolicy", "findUnique").mockResolvedValue(stored);
    m("exchangePolicy", "deleteMany").mockResolvedValue({ count: 0 });
    await expect(deletePolicy("p1", "cli")).rejects.toThrow(/no longer exists/);
    expect(m("grantDelegation", "deleteMany")).not.toHaveBeenCalled();
    expect(m("adminAuditLog", "create")).not.toHaveBeenCalled();
  });
});
