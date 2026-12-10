import { beforeEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({
  findFirst: vi.fn(),
  create: vi.fn(),
  findMany: vi.fn(),
  update: vi.fn((arg: unknown) => ({ op: "update", arg })),
  deleteMany: vi.fn((arg: unknown) => ({ op: "deleteMany", arg })),
  transaction: vi.fn(async (_ops: unknown[]) => []),
}));

vi.mock("../config.js", () => ({ config: { issuerUrl: "https://as.example.test", logLevel: "silent" } }));
vi.mock("../db.js", () => ({ prisma: { signingKey: { findFirst: h.findFirst, create: h.create, findMany: h.findMany, update: h.update, deleteMany: h.deleteMany }, $transaction: h.transaction } }));

import { Prisma } from "../generated/prisma/client.js";
import { decodeProtectedHeader, SignJWT } from "jose";
import { makeEs256Key } from "../test-helpers/keys.js";
import { AccessTokenVerificationError, ensureActiveSigningKey, getJwks, rotateSigningKey, signJwt, verifyOwnAccessToken } from "./signing-keys.js";

const p2002 = () => new Prisma.PrismaClientKnownRequestError("unique", { code: "P2002", clientVersion: "test" });

beforeEach(() => {
  h.findFirst.mockReset();
  h.create.mockReset();
  h.findMany.mockReset();
});

describe("createAndActivateKey (via ensureActiveSigningKey)", () => {
  it("creates a key when none is active", async () => {
    h.findFirst.mockResolvedValueOnce(null);
    h.create.mockResolvedValueOnce({});
    const { kid } = await ensureActiveSigningKey();
    expect(kid).toMatch(/^[0-9a-f-]{36}$/);
    const data = h.create.mock.calls[0]![0].data;
    expect(data).toMatchObject({ kid, algorithm: "ES256" });
    expect(data.publicJwk).not.toHaveProperty("d");
    expect(data.privateJwk).toHaveProperty("d");
  });

  it("returns the existing key without creating", async () => {
    h.findFirst.mockResolvedValueOnce({ kid: "existing" });
    expect(await ensureActiveSigningKey()).toEqual({ kid: "existing" });
    expect(h.create).not.toHaveBeenCalled();
  });

  it("on P2002 (lost the race) adopts the winner's key", async () => {
    h.findFirst.mockResolvedValueOnce(null).mockResolvedValueOnce({ kid: "winner", privateJwk: {} });
    h.create.mockRejectedValueOnce(p2002());
    expect(await ensureActiveSigningKey()).toEqual({ kid: "winner" });
    expect(h.create).toHaveBeenCalledTimes(1);
  });

  it("retries when the winner was already retired, then succeeds", async () => {
    h.findFirst.mockResolvedValueOnce(null).mockResolvedValueOnce(null);
    h.create.mockRejectedValueOnce(p2002()).mockResolvedValueOnce({});
    const { kid } = await ensureActiveSigningKey();
    expect(h.create).toHaveBeenCalledTimes(2);
    expect(kid).toBe(h.create.mock.calls[1]![0].data.kid);
  });

  it("gives up after 3 attempts", async () => {
    h.findFirst.mockResolvedValue(null);
    h.create.mockRejectedValue(p2002());
    await expect(ensureActiveSigningKey()).rejects.toThrow("Could not create or find an active signing key");
    expect(h.create).toHaveBeenCalledTimes(3);
  });

  it("rethrows non-P2002 errors immediately", async () => {
    h.findFirst.mockResolvedValueOnce(null);
    const boom = new Error("connection lost");
    h.create.mockRejectedValueOnce(boom);
    await expect(ensureActiveSigningKey()).rejects.toBe(boom);
    expect(h.create).toHaveBeenCalledTimes(1);
  });

  it("rethrows a Prisma error with a different code", async () => {
    h.findFirst.mockResolvedValueOnce(null);
    h.create.mockRejectedValueOnce(new Prisma.PrismaClientKnownRequestError("x", { code: "P2003", clientVersion: "test" }));
    await expect(ensureActiveSigningKey()).rejects.toMatchObject({ code: "P2003" });
  });
});

describe("getJwks", () => {
  it("selects only publicJwk and filters retired keys older than 2 hours", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-01-01T12:00:00Z"));
    h.findMany.mockResolvedValueOnce([{ publicJwk: { kid: "a" } }, { publicJwk: { kid: "b" } }]);
    expect(await getJwks()).toEqual({ keys: [{ kid: "a" }, { kid: "b" }] });
    const arg = h.findMany.mock.calls[0]![0];
    expect(arg.select).toEqual({ publicJwk: true });
    expect(arg.where.OR[0]).toEqual({ retiredAt: null });
    expect(arg.where.OR[1].retiredAt.gt.toISOString()).toBe("2026-01-01T10:00:00.000Z");
    vi.useRealTimers();
  });
});

describe("rotateSigningKey", () => {
  beforeEach(() => {
    h.update.mockClear();
    h.deleteMany.mockClear();
    h.transaction.mockClear();
  });

  it("retires the active key and keeps it by default", async () => {
    h.findFirst.mockResolvedValueOnce({ kid: "old" });
    const { removedKids } = await rotateSigningKey();
    expect(removedKids).toEqual([]);
    expect(h.update).toHaveBeenCalledWith({ where: { kid: "old" }, data: { retiredAt: expect.any(Date) } });
    expect(h.deleteMany).not.toHaveBeenCalled();
  });

  it("compromised deletes every existing key, retired ones included, before creating the new one", async () => {
    h.findFirst.mockResolvedValueOnce({ kid: "old" });
    h.findMany.mockResolvedValueOnce([{ kid: "old" }, { kid: "older" }]);
    const { kid, removedKids } = await rotateSigningKey({ compromised: true });
    expect(removedKids).toEqual(["old", "older"]);
    expect(h.update).not.toHaveBeenCalled();
    expect(h.deleteMany).toHaveBeenCalledWith({ where: { kid: { in: ["old", "older"] } } });
    // Every row is listed: no retiredAt (or any other) filter, so retired keys are deleted too.
    expect(h.findMany).toHaveBeenCalledTimes(1);
    expect(h.findMany).toHaveBeenCalledWith({ select: { kid: true } });
    const ops = h.transaction.mock.calls[0]![0];
    expect(ops[0]).toMatchObject({ op: "deleteMany" });
    expect(h.create.mock.calls[0]![0].data.kid).toBe(kid);
  });
});

describe("signJwt", () => {
  it("signs with the active key and marks the token typ at+jwt (RFC 9068)", async () => {
    const key = await makeEs256Key("active-kid");
    h.findFirst.mockResolvedValueOnce({ kid: key.kid, privateJwk: key.privateJwk });
    const header = decodeProtectedHeader(await signJwt({ sub: "x" }, 60));
    expect(header).toEqual({ alg: "ES256", kid: "active-kid", typ: "at+jwt" });
  });
});

describe("verifyOwnAccessToken", () => {
  const ISS = "https://as.example.test";
  const claims = (over: Record<string, unknown> = {}) => ({ iss: ISS, sub: "u1", aud: "https://mcp.example.test", client_id: "c1", ...over });

  /** Signs with `key` the way signJwt does, but with full control over claims. */
  const signWith = (key: Awaited<ReturnType<typeof makeEs256Key>>, payload: Record<string, unknown>, exp: string | number = "5m") =>
    new SignJWT(payload).setProtectedHeader({ alg: "ES256", kid: key.kid, typ: "at+jwt" }).setIssuedAt().setExpirationTime(exp).sign(key.privateKey);

  it("accepts a token minted by signJwt (round trip)", async () => {
    const key = await makeEs256Key("active");
    h.findFirst.mockResolvedValueOnce({ kid: key.kid, privateJwk: key.privateJwk });
    h.findMany.mockResolvedValueOnce([{ publicJwk: key.publicJwk }]);
    const token = await signJwt(claims(), 60);
    const payload = await verifyOwnAccessToken(token);
    expect(payload).toMatchObject({ sub: "u1", client_id: "c1", aud: "https://mcp.example.test" });
  });

  it("accepts a token signed by a retired key that is still published", async () => {
    const retired = await makeEs256Key("retired");
    const active = await makeEs256Key("active");
    h.findMany.mockResolvedValueOnce([{ publicJwk: active.publicJwk }, { publicJwk: retired.publicJwk }]);
    expect(await verifyOwnAccessToken(await signWith(retired, claims()))).toMatchObject({ sub: "u1" });
  });

  it("rejects a token signed by a key that is not published", async () => {
    const published = await makeEs256Key("published");
    const foreign = await makeEs256Key("published"); // same kid, different key material
    h.findMany.mockResolvedValueOnce([{ publicJwk: published.publicJwk }]);
    await expect(verifyOwnAccessToken(await signWith(foreign, claims()))).rejects.toBeInstanceOf(AccessTokenVerificationError);
  });

  it.each<[string, Record<string, unknown>, string | number | undefined]>([
    ["wrong issuer", claims({ iss: "https://evil.test" }), undefined],
    ["expired", claims(), Math.floor(Date.now() / 1000) - 10],
    ["array aud", claims({ aud: ["https://a.test"] }), undefined],
    ["empty aud", claims({ aud: "" }), undefined],
    ["missing client_id", claims({ client_id: undefined }), undefined],
    ["missing sub", claims({ sub: undefined }), undefined],
  ])("rejects %s", async (_name, payload, exp) => {
    const key = await makeEs256Key("k");
    h.findMany.mockResolvedValueOnce([{ publicJwk: key.publicJwk }]);
    await expect(verifyOwnAccessToken(await signWith(key, payload, exp))).rejects.toBeInstanceOf(AccessTokenVerificationError);
  });

  it("rejects a token without the at+jwt typ", async () => {
    const key = await makeEs256Key("k");
    h.findMany.mockResolvedValueOnce([{ publicJwk: key.publicJwk }]);
    const token = await new SignJWT(claims()).setProtectedHeader({ alg: "ES256", kid: key.kid }).setExpirationTime("5m").sign(key.privateKey);
    await expect(verifyOwnAccessToken(token)).rejects.toBeInstanceOf(AccessTokenVerificationError);
  });

  it("rejects garbage without echoing it", async () => {
    h.findMany.mockResolvedValueOnce([]);
    await expect(verifyOwnAccessToken("not-a-jwt")).rejects.toThrow(AccessTokenVerificationError);
    h.findMany.mockResolvedValueOnce([]);
    await expect(verifyOwnAccessToken("not-a-jwt")).rejects.not.toThrow(/not-a-jwt/);
  });
});
