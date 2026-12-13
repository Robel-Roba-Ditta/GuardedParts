-- Run after copying production data into staging or development.
UPDATE "User" SET "fullName" = 'User ' || id, email = 'user' || id || '@example.invalid',
  username = 'user' || id, "passwordHash" = '!', "totpSecret" = NULL, "totpEnabled" = false;
DELETE FROM "Session"; DELETE FROM "EmailToken"; DELETE FROM "BackupCode"; DELETE FROM "Passkey";
UPDATE "Supplier" SET phone = '';
