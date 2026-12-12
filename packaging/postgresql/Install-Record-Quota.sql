-- Run after Initialize-Gateway.sql, with all gateway and maintenance writers stopped.
BEGIN;
SET LOCAL ROLE mexasafe_owner;
LOCK TABLE mexasafe.records, mexasafe.binding IN ACCESS EXCLUSIVE MODE;

ALTER TABLE mexasafe.binding
    ADD COLUMN record_limit bigint NOT NULL DEFAULT 1024 CHECK (record_limit > 0),
    ADD COLUMN record_count bigint NOT NULL DEFAULT 0 CHECK (record_count >= 0);

WITH counts AS (SELECT count(*) AS total FROM mexasafe.records)
UPDATE mexasafe.binding
SET record_count = counts.total, record_limit = GREATEST(record_limit, counts.total)
FROM counts;
ALTER TABLE mexasafe.binding ADD CHECK (record_count <= record_limit);

CREATE FUNCTION mexasafe.account_records() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE mexasafe.binding SET record_count = record_count + 1
        WHERE singleton AND record_count < record_limit;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Mexasafe record capacity reached' USING ERRCODE = 'MX001';
        END IF;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE mexasafe.binding SET record_count = record_count - 1 WHERE singleton;
    ELSE
        UPDATE mexasafe.binding SET record_count = 0 WHERE singleton;
    END IF;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION mexasafe.account_records() FROM PUBLIC;
CREATE TRIGGER account_records AFTER INSERT OR DELETE ON mexasafe.records
FOR EACH ROW EXECUTE FUNCTION mexasafe.account_records();
CREATE TRIGGER reset_record_count AFTER TRUNCATE ON mexasafe.records
FOR EACH STATEMENT EXECUTE FUNCTION mexasafe.account_records();

-- Match the records-before-binding order used by inserts and the quota trigger.
CREATE OR REPLACE FUNCTION mexasafe.begin_restore(resource_id bytea) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    LOCK TABLE mexasafe.records, mexasafe.binding IN SHARE ROW EXCLUSIVE MODE;
    RETURN EXISTS (
        SELECT 1 FROM mexasafe.binding AS binding
        WHERE binding.resource = resource_id AND binding.record_count = 0
    ) AND NOT EXISTS (SELECT 1 FROM mexasafe.records);
END
$$;
GRANT SELECT (record_limit) ON mexasafe.binding
TO mexasafe_read, mexasafe_write, mexasafe_backup, mexasafe_restore;
COMMIT;
