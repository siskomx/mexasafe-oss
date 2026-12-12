-- Run once as an administrator on the independently administered audit cluster.
BEGIN;
CREATE ROLE mexasafe_audit_owner NOLOGIN;
CREATE ROLE mexasafe_audit_writer NOLOGIN;
CREATE ROLE mexasafe_audit_reader NOLOGIN;
COMMIT;
