-- AlterTable
ALTER TABLE "authorization_requests" ADD COLUMN     "shown_delegations" JSONB NOT NULL DEFAULT '[]';

-- CreateTable
CREATE TABLE "exchange_policies" (
    "id" TEXT NOT NULL,
    "actor_client_id" TEXT NOT NULL,
    "actor_resource" TEXT NOT NULL,
    "target_resource" TEXT NOT NULL,
    "scopes" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "created_by" TEXT NOT NULL,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "exchange_policies_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "grant_delegations" (
    "id" TEXT NOT NULL,
    "grant_id" TEXT NOT NULL,
    "target_resource" TEXT NOT NULL,
    "scopes" TEXT[],
    "released_claims" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "granted_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "grant_delegations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "exchange_policies_actor_resource_idx" ON "exchange_policies"("actor_resource");

-- CreateIndex
CREATE UNIQUE INDEX "exchange_policies_actor_resource_target_resource_key" ON "exchange_policies"("actor_resource", "target_resource");

-- CreateIndex
CREATE UNIQUE INDEX "grant_delegations_grant_id_target_resource_key" ON "grant_delegations"("grant_id", "target_resource");

-- AddForeignKey
ALTER TABLE "grant_delegations" ADD CONSTRAINT "grant_delegations_grant_id_fkey" FOREIGN KEY ("grant_id") REFERENCES "grants"("id") ON DELETE CASCADE ON UPDATE CASCADE;
