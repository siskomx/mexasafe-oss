-- Run after Install-Record-Quota.sql with all writers stopped.
BEGIN;
SET LOCAL ROLE mexasafe_owner;
LOCK TABLE mexasafe.records, mexasafe.binding IN ACCESS EXCLUSIVE MODE;

ALTER TABLE mexasafe.binding
    ADD COLUMN history_limit bigint NOT NULL DEFAULT 4096 CHECK (history_limit > 0),
    ADD COLUMN history_count bigint NOT NULL DEFAULT 0 CHECK (history_count >= 0),
    ADD CHECK (history_count <= history_limit);
CREATE TABLE mexasafe.record_history (
    id bytea NOT NULL CHECK (octet_length(id) = 16),
    revision bigint NOT NULL CHECK (revision > 0),
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 49 AND 560),
    PRIMARY KEY (id, revision)
);

CREATE FUNCTION mexasafe.retain_revision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO mexasafe.record_history VALUES (OLD.id, OLD.revision, OLD.body);
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION mexasafe.retain_revision() FROM PUBLIC;
CREATE TRIGGER retain_revision AFTER UPDATE OF revision, body ON mexasafe.records
FOR EACH ROW WHEN (OLD.revision IS DISTINCT FROM NEW.revision OR OLD.body IS DISTINCT FROM NEW.body)
EXECUTE FUNCTION mexasafe.retain_revision();

CREATE FUNCTION mexasafe.account_history() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        UPDATE mexasafe.binding SET history_count = history_count + 1
        WHERE singleton AND history_count < history_limit;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Mexasafe revision capacity reached' USING ERRCODE = 'MX001';
        END IF;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE mexasafe.binding SET history_count = history_count - 1 WHERE singleton;
    ELSE
        UPDATE mexasafe.binding SET history_count = 0 WHERE singleton;
    END IF;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION mexasafe.account_history() FROM PUBLIC;
CREATE TRIGGER account_history AFTER INSERT OR DELETE ON mexasafe.record_history
FOR EACH ROW EXECUTE FUNCTION mexasafe.account_history();
CREATE TRIGGER reset_history_count AFTER TRUNCATE ON mexasafe.record_history
FOR EACH STATEMENT EXECUTE FUNCTION mexasafe.account_history();

CREATE OR REPLACE FUNCTION mexasafe.begin_restore(resource_id bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    LOCK TABLE mexasafe.records, mexasafe.record_history, mexasafe.binding IN SHARE ROW EXCLUSIVE MODE;
    RETURN EXISTS (
        SELECT 1 FROM mexasafe.binding AS binding
        WHERE binding.resource = resource_id AND binding.record_count = 0 AND binding.history_count = 0
    ) AND NOT EXISTS (SELECT 1 FROM mexasafe.records)
      AND NOT EXISTS (SELECT 1 FROM mexasafe.record_history);
END
$$;
GRANT SELECT (history_limit) ON mexasafe.binding
TO mexasafe_read, mexasafe_write, mexasafe_backup, mexasafe_restore;
GRANT SELECT (id, revision, body) ON mexasafe.record_history TO mexasafe_backup, mexasafe_restore;
GRANT INSERT (id, revision, body) ON mexasafe.record_history TO mexasafe_restore;
COMMIT;
