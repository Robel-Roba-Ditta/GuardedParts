GRANT USAGE ON SCHEMA public TO gp_app, gp_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO gp_app, gp_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO gp_app, gp_worker;
REVOKE ALL ON "_prisma_migrations" FROM gp_app, gp_worker;
REVOKE UPDATE, DELETE ON "StockEntry" FROM gp_app, gp_worker;
REVOKE UPDATE, DELETE ON "RetiredName" FROM gp_app, gp_worker;
REVOKE UPDATE, DELETE ON "AuditLog" FROM gp_app;
REVOKE UPDATE ON "AuditLog" FROM gp_worker;
REVOKE INSERT, UPDATE, DELETE ON "ChainAnchor" FROM gp_app;
