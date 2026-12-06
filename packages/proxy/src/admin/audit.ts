import type { Prisma } from "../generated/prisma/client.js";

export interface AuditEntry {
  actor: string;
  action: string;
  target: string;
  before?: Prisma.InputJsonValue | null;
  after?: Prisma.InputJsonValue | null;
}

/** The one place an AdminAuditLog row is written, inside the caller's transaction
 * so the entry commits or rolls back with the change it records. A missing or
 * null before/after is stored as SQL NULL. */
export async function writeAudit(tx: Prisma.TransactionClient, entry: AuditEntry): Promise<void> {
  await tx.adminAuditLog.create({
    data: {
      actor: entry.actor,
      action: entry.action,
      target: entry.target,
      before: entry.before ?? undefined,
      after: entry.after ?? undefined,
    },
  });
}
