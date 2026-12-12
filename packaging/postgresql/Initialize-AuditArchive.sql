-- Run in a dedicated archive database after Initialize-AuditRoles.sql.
BEGIN;
CREATE SCHEMA mexasafe_audit AUTHORIZATION mexasafe_audit_owner;
REVOKE ALL ON SCHEMA mexasafe_audit FROM PUBLIC;
SET LOCAL ROLE mexasafe_audit_owner;

CREATE TABLE mexasafe_audit.streams (
    vault bytea PRIMARY KEY CHECK (octet_length(vault) = 16 AND vault <> decode(repeat('00', 16), 'hex')),
    uploader name NOT NULL UNIQUE,
    through_checkpoint bytea NOT NULL DEFAULT decode(repeat('00', 40), 'hex')
        CHECK (octet_length(through_checkpoint) = 40)
);

CREATE TABLE mexasafe_audit.segments (
    vault bytea NOT NULL REFERENCES mexasafe_audit.streams(vault),
    previous_checkpoint bytea NOT NULL CHECK (octet_length(previous_checkpoint) = 40),
    through_checkpoint bytea NOT NULL CHECK (octet_length(through_checkpoint) = 40),
    checksum bytea NOT NULL CHECK (octet_length(checksum) = 32),
    archive bytea NOT NULL CHECK (octet_length(archive) BETWEEN 227 AND 8061032),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (vault, through_checkpoint),
    UNIQUE (vault, previous_checkpoint)
);

CREATE FUNCTION mexasafe_audit.sequence_number(checkpoint bytea) RETURNS bigint
LANGUAGE sql IMMUTABLE STRICT
SET search_path = pg_catalog, pg_temp
RETURN (
    SELECT bit_or(get_byte(checkpoint, byte)::bigint << (8 * byte))
    FROM generate_series(0, 7) AS bytes(byte)
);

-- No uploader has table privileges. Bind session_user to a single stream
-- and lock that stream so retries and concurrent uploads serialize.
CREATE FUNCTION mexasafe_audit.append_segment(vault_id bytea, body bytea, expected_sha256 bytea)
RETURNS bytea
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    head bytea;
    previous bytea;
    ending bytea;
    previous_sequence bigint;
    ending_sequence bigint;
BEGIN
    SELECT streams.through_checkpoint INTO head
    FROM mexasafe_audit.streams AS streams
    WHERE streams.vault = vault_id AND streams.uploader = session_user
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown archive stream' USING ERRCODE = '42501';
    END IF;
    IF body IS NULL OR octet_length(body) NOT BETWEEN 227 AND 8061032
        OR substring(body FROM 1 FOR 8) <> decode('4d58444141520100', 'hex')
        OR substring(body FROM 9 FOR 16) <> vault_id
        OR expected_sha256 IS NULL OR octet_length(expected_sha256) <> 32
        OR sha256(body) <> expected_sha256
    THEN
        RAISE EXCEPTION 'Invalid archive' USING ERRCODE = '22023';
    END IF;

    previous := substring(body FROM 25 FOR 40);
    ending := substring(body FROM 65 FOR 40);
    previous_sequence := mexasafe_audit.sequence_number(previous);
    ending_sequence := mexasafe_audit.sequence_number(ending);
    IF previous_sequence < 0 OR ending_sequence <= previous_sequence THEN
        RAISE EXCEPTION 'Invalid archive checkpoints' USING ERRCODE = '22023';
    END IF;
    IF ending_sequence - previous_sequence > 65536
        OR octet_length(body) <> 104 + 123 * (ending_sequence - previous_sequence)
    THEN
        RAISE EXCEPTION 'Invalid archive extent' USING ERRCODE = '22023';
    END IF;
    IF sha256(substring(body FROM octet_length(body) - 120)) <> substring(ending FROM 9) THEN
        RAISE EXCEPTION 'Invalid archive tail' USING ERRCODE = '22023';
    END IF;

    IF EXISTS (
        SELECT 1 FROM mexasafe_audit.segments AS segments
        WHERE segments.vault = vault_id AND segments.through_checkpoint = ending
            AND segments.checksum = expected_sha256 AND segments.archive = body
    ) THEN
        RETURN expected_sha256;
    END IF;
    IF head <> previous THEN
        RAISE EXCEPTION 'Archive does not extend stream' USING ERRCODE = '22023';
    END IF;

    INSERT INTO mexasafe_audit.segments (vault, previous_checkpoint, through_checkpoint, checksum, archive)
    VALUES (vault_id, previous, ending, expected_sha256, body);
    UPDATE mexasafe_audit.streams SET through_checkpoint = ending WHERE vault = vault_id;
    RETURN expected_sha256;
END
$$;

REVOKE ALL ON FUNCTION mexasafe_audit.sequence_number(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION mexasafe_audit.append_segment(bytea, bytea, bytea) FROM PUBLIC;
GRANT USAGE ON SCHEMA mexasafe_audit TO mexasafe_audit_writer, mexasafe_audit_reader;
GRANT EXECUTE ON FUNCTION mexasafe_audit.append_segment(bytea, bytea, bytea) TO mexasafe_audit_writer;
GRANT SELECT ON mexasafe_audit.segments TO mexasafe_audit_reader;
COMMIT;
