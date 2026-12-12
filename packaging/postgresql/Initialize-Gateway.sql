-- Run once in each dedicated Mexasafe database after Initialize-Roles.sql.
BEGIN;

CREATE SCHEMA mexasafe AUTHORIZATION mexasafe_owner;
REVOKE ALL ON SCHEMA mexasafe FROM PUBLIC;
SET LOCAL ROLE mexasafe_owner;

CREATE TABLE mexasafe.binding (
    singleton boolean PRIMARY KEY CHECK (singleton),
    resource bytea NOT NULL CHECK (octet_length(resource) = 16)
);
CREATE TABLE mexasafe.records (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 16),
    revision bigint NOT NULL CHECK (revision > 0),
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 49 AND 560)
);

CREATE FUNCTION mexasafe.put_record(
    resource_id bytea, record_id bytea, expected bigint, ciphertext bytea
) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    next_revision bigint;
BEGIN
    IF resource_id IS NULL OR octet_length(resource_id) <> 16
        OR record_id IS NULL OR octet_length(record_id) <> 16
        OR expected IS NULL OR expected < 0 OR expected = 9223372036854775807
        OR ciphertext IS NULL OR octet_length(ciphertext) NOT BETWEEN 49 AND 560
    THEN
        RAISE EXCEPTION 'Invalid record parameters' USING ERRCODE = '22023';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM mexasafe.binding AS binding WHERE binding.resource = resource_id
    ) THEN
        RAISE EXCEPTION 'Invalid resource binding' USING ERRCODE = '22023';
    END IF;
    IF expected = 0 THEN
        INSERT INTO mexasafe.records (id, revision, body) VALUES (record_id, 1, ciphertext)
        ON CONFLICT (id) DO NOTHING
        RETURNING revision INTO next_revision;
    ELSE
        UPDATE mexasafe.records SET revision = expected + 1, body = ciphertext
        WHERE id = record_id AND revision = expected
        RETURNING revision INTO next_revision;
    END IF;
    RETURN next_revision;
END
$$;

REVOKE ALL ON FUNCTION mexasafe.put_record(bytea, bytea, bigint, bytea) FROM PUBLIC;

-- The restore login is provisioned for a quarantined destination only.
-- Hold these locks through the caller's transaction so a racing write
-- cannot change the verified binding or populate the empty destination.
CREATE FUNCTION mexasafe.begin_restore(resource_id bytea) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    LOCK TABLE mexasafe.binding, mexasafe.records IN SHARE ROW EXCLUSIVE MODE;
    RETURN NOT EXISTS (SELECT 1 FROM mexasafe.records)
        AND EXISTS (
            SELECT 1 FROM mexasafe.binding AS binding WHERE binding.resource = resource_id
        );
END
$$;

REVOKE ALL ON FUNCTION mexasafe.begin_restore(bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA mexasafe TO mexasafe_read, mexasafe_write;
GRANT SELECT (resource) ON mexasafe.binding TO mexasafe_read, mexasafe_write;
GRANT SELECT (id, revision, body) ON mexasafe.records TO mexasafe_read;
GRANT EXECUTE ON FUNCTION mexasafe.put_record(bytea, bytea, bigint, bytea) TO mexasafe_write;
GRANT USAGE ON SCHEMA mexasafe TO mexasafe_backup, mexasafe_restore;
GRANT SELECT (resource) ON mexasafe.binding TO mexasafe_backup;
GRANT SELECT (id, revision, body) ON mexasafe.records TO mexasafe_backup;
GRANT INSERT (id, revision, body) ON mexasafe.records TO mexasafe_restore;
GRANT SELECT (resource) ON mexasafe.binding TO mexasafe_restore;
GRANT SELECT (id, revision, body) ON mexasafe.records TO mexasafe_restore;
GRANT EXECUTE ON FUNCTION mexasafe.begin_restore(bytea) TO mexasafe_restore;

COMMIT;
