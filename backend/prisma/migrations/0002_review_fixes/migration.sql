CREATE TABLE "RetiredName" (
  "hash" TEXT NOT NULL,
  CONSTRAINT "RetiredName_pkey" PRIMARY KEY ("hash")
);

-- One waiting role request per user.
CREATE UNIQUE INDEX "RoleRequest_one_pending" ON "RoleRequest"("userId") WHERE "status" = 'PENDING';
