import { describe, expect, it, vi } from "vitest";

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
import { ExchangePolicyError, validatePolicyInput } from "./exchange-policy.js";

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
