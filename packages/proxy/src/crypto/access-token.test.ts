import { beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  signJwt: vi.fn(async (payload: Record<string, unknown>, expiresIn: number) => JSON.stringify({ payload, expiresIn })),
  servers: new Map<string, { scopes: Array<{ name: string; shortLived?: boolean }>; releaseClaims?: string[] }>(),
  findUnique: vi.fn(),
  claimMap: {} as Record<string, string>,
}));
vi.mock("../db.js", () => ({ prisma: { user: { findUnique: h.findUnique } } }));

vi.mock("./signing-keys.js", () => ({ signJwt: h.signJwt }));
vi.mock("../logger.js", () => ({ createLogger: () => ({ warn: vi.fn(), info: vi.fn(), error: vi.fn() }) }));
vi.mock("../resource-registry.js", () => ({
  lookupResourceServer: (id: string) => {
    const s = h.servers.get(id);
    return s && { releaseClaims: [], ...s };
  },
  isRegisteredResource: (id: string) => h.servers.has(id),
}));
vi.mock("../config.js", () => ({ config: { issuerUrl: "https://as.example.test", get claimMap() { return h.claimMap; } } }));

import { mintAccessToken, UnregisteredResourceError } from "./access-token.js";

const RESOURCE = "https://mcp.example.test";
const params = (over: Record<string, unknown> = {}) => ({ userId: "u1", clientId: "c1", resource: RESOURCE, scopes: ["read"], releaseClaims: [], ...over }) as Parameters<typeof mintAccessToken>[0];

beforeEach(() => {
  h.signJwt.mockClear();
  h.servers.clear();
  h.servers.set(RESOURCE, { scopes: [{ name: "read" }, { name: "write" }, { name: "admin", shortLived: true }] });
});

describe("mintAccessToken", () => {
  it("signs a single-string aud with the expected claims", async () => {
    await mintAccessToken(params({ scopes: ["read", "write"] }));
    const [payload] = h.signJwt.mock.calls[0]!;
    expect(payload).toMatchObject({ iss: "https://as.example.test", sub: "u1", aud: RESOURCE, client_id: "c1", scope: "read write" });
    expect(typeof payload["aud"]).toBe("string");
    expect(typeof payload["jti"]).toBe("string");
  });

  it("generates a distinct jti per token", async () => {
    await mintAccessToken(params());
    await mintAccessToken(params());
    expect(h.signJwt.mock.calls[0]![0]["jti"]).not.toBe(h.signJwt.mock.calls[1]![0]["jti"]);
  });

  it("uses a 900 s lifetime by default", async () => {
    const out = await mintAccessToken(params());
    expect(out.expiresIn).toBe(900);
    expect(h.signJwt.mock.calls[0]![1]).toBe(900);
  });

  it("uses 300 s when any granted scope is shortLived", async () => {
    const out = await mintAccessToken(params({ scopes: ["read", "admin"] }));
    expect(out.expiresIn).toBe(300);
    expect(h.signJwt.mock.calls[0]![1]).toBe(300);
  });

  it("ignores a shortLived flag on a scope that was not granted", async () => {
    expect((await mintAccessToken(params({ scopes: ["write"] }))).expiresIn).toBe(900);
  });

  it("throws UnregisteredResourceError for an unregistered resource, signing nothing", async () => {
    await expect(mintAccessToken(params({ resource: "https://gone.test" }))).rejects.toBeInstanceOf(UnregisteredResourceError);
    expect(h.signJwt).not.toHaveBeenCalled();
  });

  it("mints only scopes the server still declares", async () => {
    const out = await mintAccessToken(params({ scopes: ["read", "dropped", "write"] }));
    expect(h.signJwt.mock.calls[0]![0]["scope"]).toBe("read write");
    expect(out.scopes).toEqual(["read", "write"]);
  });

  it("drops offline_access and undeclared scopes, and bases the lifetime on what is left", async () => {
    h.servers.set(RESOURCE, { scopes: [{ name: "read" }] }); // admin (shortLived) no longer declared
    const out = await mintAccessToken(params({ scopes: ["read", "admin", "offline_access"] }));
    expect(h.signJwt.mock.calls[0]![0]["scope"]).toBe("read");
    expect(out.expiresIn).toBe(900);
  });

  it("throws for an array audience", async () => {
    await expect(mintAccessToken(params({ resource: [RESOURCE, "https://b.test"] }))).rejects.toThrow(/single string/);
    expect(h.signJwt).not.toHaveBeenCalled();
  });

  it.each([["", /non-empty string/], [undefined, /non-empty string/], [null, /non-empty string/], [42, /non-empty string/]])("throws for audience %j", async (resource, msg) => {
    await expect(mintAccessToken(params({ resource }))).rejects.toThrow(msg);
    expect(h.signJwt).not.toHaveBeenCalled();
  });

  describe("released claims", () => {
    const RELEASE = "https://release.test";
    beforeEach(() => {
      h.servers.set(RELEASE, { scopes: [{ name: "read" }], releaseClaims: ["email", "groups", "constellation_username", "missing"] });
      h.findUnique.mockReset();
    });

    const ALL = ["email", "groups", "constellation_username", "missing"];

    it("adds present claims at the top level and keeps the protocol claims", async () => {
      h.findUnique.mockResolvedValue({ lastKnownClaims: { sub: "upstream", email: "j@x", groups: ["g"], constellation_username: "jrybka" } });
      await mintAccessToken(params({ resource: RELEASE, releaseClaims: ALL }));
      const [payload] = h.signJwt.mock.calls[0]!;
      expect(payload).toMatchObject({ sub: "u1", aud: RELEASE, client_id: "c1", email: "j@x", groups: ["g"], constellation_username: "jrybka" });
      expect(payload).not.toHaveProperty("missing");
      expect(h.findUnique.mock.calls[0]![0].where).toEqual({ id: "u1" });
    });

    it("applies the claim map", async () => {
      h.claimMap = { groups: "roles" };
      h.findUnique.mockResolvedValue({ lastKnownClaims: { roles: ["r"], groups: ["wrong"] } });
      await mintAccessToken(params({ resource: RELEASE, releaseClaims: ALL }));
      expect(h.signJwt.mock.calls[0]![0]["groups"]).toEqual(["r"]);
      h.claimMap = {};
    });

    it("releases nothing for a local-account user", async () => {
      h.findUnique.mockResolvedValue({ lastKnownClaims: null });
      await mintAccessToken(params({ resource: RELEASE, releaseClaims: ALL }));
      expect(Object.keys(h.signJwt.mock.calls[0]![0]).sort()).toEqual(["aud", "client_id", "iss", "jti", "scope", "sub"]);
    });

    it("mints only the claims the caller passes, not the registry's whole list", async () => {
      h.findUnique.mockResolvedValue({ lastKnownClaims: { email: "j@x", groups: ["g"] } });
      await mintAccessToken(params({ resource: RELEASE, releaseClaims: ["email"] }));
      const [payload] = h.signJwt.mock.calls[0]!;
      expect(payload).toHaveProperty("email", "j@x");
      expect(payload).not.toHaveProperty("groups");
    });

    it("does not read the user when no claims are passed, even if the registry releases some", async () => {
      await mintAccessToken(params({ resource: RELEASE }));
      expect(h.findUnique).not.toHaveBeenCalled();
    });

    it("does not read the user when the resource releases nothing", async () => {
      await mintAccessToken(params());
      expect(h.findUnique).not.toHaveBeenCalled();
    });

    it("never lets a released value override a protocol claim", async () => {
      h.servers.set(RELEASE, { scopes: [{ name: "read" }], releaseClaims: ["sub"] });
      h.findUnique.mockResolvedValue({ lastKnownClaims: { sub: "evil" } });
      await expect(mintAccessToken(params({ resource: RELEASE, releaseClaims: ["sub"] }))).rejects.toThrow(/reserved/);
      expect(h.signJwt).not.toHaveBeenCalled();
    });
  });

  describe("actor and maxTtlSeconds (token exchange)", () => {
    it("emits act only when an actor is given", async () => {
      await mintAccessToken(params());
      expect(h.signJwt.mock.calls[0]![0]).not.toHaveProperty("act");
      await mintAccessToken(params({ actor: { sub: "actor-client" } }));
      expect(h.signJwt.mock.calls[1]![0]["act"]).toEqual({ sub: "actor-client" });
    });

    it("cannot be shadowed or injected by a released claim named act (reserved, so minting fails)", async () => {
      const RELEASE = "https://release.test";
      h.servers.set(RELEASE, { scopes: [{ name: "read" }], releaseClaims: ["act"] });
      h.findUnique.mockReset();
      h.findUnique.mockResolvedValue({ lastKnownClaims: { act: { sub: "forged" } } });
      await expect(mintAccessToken(params({ resource: RELEASE, releaseClaims: ["act"], actor: { sub: "real" } }))).rejects.toThrow(/reserved/);
      await expect(mintAccessToken(params({ resource: RELEASE, releaseClaims: ["act"] }))).rejects.toThrow(/reserved/);
      expect(h.signJwt).not.toHaveBeenCalled();
    });

    it("clamps the lifetime below the default", async () => {
      const out = await mintAccessToken(params({ maxTtlSeconds: 120 }));
      expect(out.expiresIn).toBe(120);
      expect(h.signJwt.mock.calls[0]![1]).toBe(120);
    });

    it("keeps the default when the cap is larger", async () => {
      expect((await mintAccessToken(params({ maxTtlSeconds: 3600 }))).expiresIn).toBe(900);
    });

    it("applies the cap on top of a shortLived scope", async () => {
      expect((await mintAccessToken(params({ scopes: ["admin"], maxTtlSeconds: 3600 }))).expiresIn).toBe(300);
      expect((await mintAccessToken(params({ scopes: ["admin"], maxTtlSeconds: 60 }))).expiresIn).toBe(60);
    });

    it.each([0, -5, Number.NaN, Number.POSITIVE_INFINITY])("throws for maxTtlSeconds %s", async (maxTtlSeconds) => {
      await expect(mintAccessToken(params({ maxTtlSeconds }))).rejects.toThrow(/maxTtlSeconds/);
      expect(h.signJwt).not.toHaveBeenCalled();
    });
  });

  it("refuses a resource that is not in the registry (defence in depth)", async () => {
    await expect(mintAccessToken(params({ resource: "https://unregistered.test" }))).rejects.toThrow(/not a registered resource/);
    expect(h.signJwt).not.toHaveBeenCalled();
  });
});
