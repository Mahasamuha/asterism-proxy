import { prisma } from "../db.js";

/** Prisma filter for a user who may still sign in and receive tokens: not
 * deactivated, and not a local account switched off. Sessions and every token
 * grant use this one predicate. */
export const ACTIVE_USER_WHERE = {
  deactivatedAt: null,
  OR: [{ localUser: null }, { localUser: { isActive: true } }],
};

/** A deactivated user (User.deactivatedAt, or a LocalUser with isActive=false)
 * must not receive tokens from any grant. */
export async function isUserActive(userId: string): Promise<boolean> {
  const user = await prisma.user.findFirst({ where: { id: userId, ...ACTIVE_USER_WHERE }, select: { id: true } });
  return user !== null;
}
