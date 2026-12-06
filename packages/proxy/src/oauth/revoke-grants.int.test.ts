import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { prisma } from "../db.js";
import { disconnectDb, truncateAll } from "../test-helpers/db.js";
import { seedClient, seedGrant, seedRefreshToken, seedUser } from "../test-helpers/seed.js";
import { revokeGrantsWhere } from "./revoke-grants.js";

beforeEach(truncateAll);
afterAll(disconnectDb);

const T0 = new Date("2026-01-01T00:00:00Z");
const T1 = new Date("2026-02-01T00:00:00Z");

describe("revokeGrantsWhere", () => {
  it("P0 revokes live grants and their live tokens; already-revoked rows keep their revokedAt", async () => {
    const user = await seedUser();
    await seedClient({ clientId: "https://a.example.com/c.json" });
    const a = await seedGrant({ userId: user.id, clientId: "https://a.example.com/c.json", resource: "https://r1.example.test" });
    const b = await seedGrant({ userId: user.id, clientId: "https://a.example.com/c.json", resource: "https://r2.example.test", revokedAt: T0 });
    const ta = await seedRefreshToken({ userId: user.id, clientId: a.clientId, grantId: a.id });
    const tb = await seedRefreshToken({ userId: user.id, clientId: b.clientId, grantId: b.id, revokedAt: T0 });

    const result = await prisma.$transaction((tx) => revokeGrantsWhere(tx, { id: { in: [a.id, b.id] } }, T1));

    expect(result).toEqual({ grants: 1, tokens: 1 });
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: a.id } })).revokedAt).toEqual(T1);
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: b.id } })).revokedAt).toEqual(T0);
    expect((await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: ta.row.tokenHash } })).revokedAt).toEqual(T1);
    expect((await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: tb.row.tokenHash } })).revokedAt).toEqual(T0);
  });

  it("P1 a where that matches nothing changes nothing", async () => {
    const user = await seedUser();
    await seedClient({ clientId: "https://a.example.com/c.json" });
    const a = await seedGrant({ userId: user.id, clientId: "https://a.example.com/c.json" });
    expect(await prisma.$transaction((tx) => revokeGrantsWhere(tx, { id: "nope" }, T1))).toEqual({ grants: 0, tokens: 0 });
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: a.id } })).revokedAt).toBeNull();
  });

  it("P0 a where by clientId leaves other clients' grants and tokens untouched", async () => {
    const user = await seedUser();
    await seedClient({ clientId: "https://a.example.com/c.json" });
    await seedClient({ clientId: "https://b.example.com/c.json" });
    const a = await seedGrant({ userId: user.id, clientId: "https://a.example.com/c.json" });
    const b = await seedGrant({ userId: user.id, clientId: "https://b.example.com/c.json" });
    await seedRefreshToken({ userId: user.id, clientId: a.clientId, grantId: a.id });
    const tb = await seedRefreshToken({ userId: user.id, clientId: b.clientId, grantId: b.id });

    const result = await prisma.$transaction((tx) => revokeGrantsWhere(tx, { clientId: "https://a.example.com/c.json" }, T1));

    expect(result).toEqual({ grants: 1, tokens: 1 });
    expect((await prisma.grant.findUniqueOrThrow({ where: { id: b.id } })).revokedAt).toBeNull();
    expect((await prisma.refreshToken.findUniqueOrThrow({ where: { tokenHash: tb.row.tokenHash } })).revokedAt).toBeNull();
  });
});
