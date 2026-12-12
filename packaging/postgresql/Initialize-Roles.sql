-- Run once as an administrator on the dedicated deployment cluster.
-- Login credentials are created and assigned separately.
BEGIN;
CREATE ROLE mexasafe_owner NOLOGIN;
CREATE ROLE mexasafe_read NOLOGIN;
CREATE ROLE mexasafe_write NOLOGIN;
CREATE ROLE mexasafe_backup NOLOGIN;
CREATE ROLE mexasafe_restore NOLOGIN;
COMMIT;
