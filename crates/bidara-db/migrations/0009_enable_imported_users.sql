-- Bidara 0009: user hasil impor Cacti semua enabled=FALSE
-- (mapping importer), sehingga admin hasil setup pun tidak bisa
-- login. Aktifkan: mereka belum berpassword (must-reset) dan role
-- client tanpa ACL = default deny, jadi aman. Admin mengatur
-- password/role/ACL di User Management.
BEGIN;
UPDATE users SET enabled=TRUE WHERE password_hash IS NULL;
COMMIT;
