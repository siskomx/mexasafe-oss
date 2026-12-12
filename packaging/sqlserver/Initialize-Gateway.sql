:ON ERROR EXIT

-- Run with sqlcmd in a dedicated Mexasafe application database.
SET XACT_ABORT ON;
SET NOCOUNT ON;

IF DB_ID() <= 4
    THROW 51000, 'Select a dedicated Mexasafe application database.', 1;

BEGIN TRANSACTION;

IF SCHEMA_ID(N'mexasafe') IS NOT NULL
    THROW 51001, 'The Mexasafe gateway schema already exists.', 1;

EXEC(N'CREATE SCHEMA mexasafe AUTHORIZATION dbo');

CREATE ROLE mexasafe_record_read AUTHORIZATION dbo;
CREATE ROLE mexasafe_record_create AUTHORIZATION dbo;
CREATE ROLE mexasafe_record_update AUTHORIZATION dbo;
CREATE ROLE mexasafe_record_delete AUTHORIZATION dbo;

CREATE TABLE mexasafe.records (
    record_id binary(16) NOT NULL PRIMARY KEY,
    revision bigint NOT NULL CHECK (revision > 0),
    value varbinary(560) NULL,
    CONSTRAINT CK_mexasafe_record_id CHECK (record_id <> 0x00000000000000000000000000000000),
    CONSTRAINT CK_mexasafe_record_value CHECK (value IS NULL OR (DATALENGTH(value) BETWEEN 49 AND 560 AND SUBSTRING(value, 1, 8) = 0x4D58524F57000100))
);
GO

CREATE PROCEDURE mexasafe.gateway_version
AS
BEGIN
    SET NOCOUNT ON;
    SELECT CONVERT(bigint, 1);
END;
GO

CREATE PROCEDURE mexasafe.read_record
    @record_id varbinary(max)
AS
BEGIN
    SET NOCOUNT ON;
    IF @record_id IS NULL OR DATALENGTH(@record_id) <> 16 OR @record_id = 0x00000000000000000000000000000000
        THROW 51002, 'Invalid record ID.', 1;

    SELECT revision, value
    FROM mexasafe.records
    WHERE record_id = CONVERT(binary(16), @record_id) AND value IS NOT NULL;
END;
GO

CREATE PROCEDURE mexasafe.create_record
    @record_id varbinary(max),
    @value varbinary(max),
    @committed_revision bigint OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0
        THROW 51003, 'Gateway writes require autocommit mode.', 1;
    SET XACT_ABORT ON;
    IF @record_id IS NULL OR DATALENGTH(@record_id) <> 16 OR @record_id = 0x00000000000000000000000000000000
        OR @value IS NULL OR DATALENGTH(@value) NOT BETWEEN 49 AND 560 OR SUBSTRING(@value, 1, 8) <> 0x4D58524F57000100
        THROW 51002, 'Invalid record ID or value.', 1;

    BEGIN TRY
        INSERT mexasafe.records (record_id, revision, value)
        VALUES (CONVERT(binary(16), @record_id), 1, @value);
    END TRY
    BEGIN CATCH
        IF ERROR_NUMBER() NOT IN (2601, 2627)
            THROW;
        SET @committed_revision = NULL;
        RETURN;
    END CATCH;

    SET @committed_revision = 1;
END;
GO

CREATE PROCEDURE mexasafe.update_record
    @record_id varbinary(max),
    @expected_revision bigint,
    @value varbinary(max),
    @committed_revision bigint OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0
        THROW 51003, 'Gateway writes require autocommit mode.', 1;
    SET XACT_ABORT ON;
    IF @record_id IS NULL OR DATALENGTH(@record_id) <> 16 OR @record_id = 0x00000000000000000000000000000000
        OR @expected_revision IS NULL OR @expected_revision NOT BETWEEN 1 AND 9223372036854775806
        OR @value IS NULL OR DATALENGTH(@value) NOT BETWEEN 49 AND 560 OR SUBSTRING(@value, 1, 8) <> 0x4D58524F57000100
        THROW 51002, 'Invalid record ID, revision, or value.', 1;

    UPDATE mexasafe.records
    SET revision = revision + 1, value = @value
    WHERE record_id = CONVERT(binary(16), @record_id)
        AND revision = @expected_revision AND value IS NOT NULL;

    SET @committed_revision = CASE WHEN @@ROWCOUNT = 1 THEN @expected_revision + 1 END;
END;
GO

CREATE PROCEDURE mexasafe.delete_record
    @record_id varbinary(max),
    @expected_revision bigint,
    @committed_revision bigint OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0
        THROW 51003, 'Gateway writes require autocommit mode.', 1;
    SET XACT_ABORT ON;
    IF @record_id IS NULL OR DATALENGTH(@record_id) <> 16 OR @record_id = 0x00000000000000000000000000000000
        OR @expected_revision IS NULL OR @expected_revision NOT BETWEEN 1 AND 9223372036854775806
        THROW 51002, 'Invalid record ID or revision.', 1;

    -- Keep the revision and retired ID so a stale writer cannot target a recreated record.
    UPDATE mexasafe.records
    SET revision = revision + 1, value = NULL
    WHERE record_id = CONVERT(binary(16), @record_id)
        AND revision = @expected_revision AND value IS NOT NULL;

    SET @committed_revision = CASE WHEN @@ROWCOUNT = 1 THEN @expected_revision + 1 END;
END;
GO

DENY SELECT, INSERT, UPDATE, DELETE ON OBJECT::mexasafe.records TO
    mexasafe_record_read, mexasafe_record_create, mexasafe_record_update, mexasafe_record_delete;
GRANT EXECUTE ON OBJECT::mexasafe.gateway_version TO
    mexasafe_record_read, mexasafe_record_create, mexasafe_record_update, mexasafe_record_delete;
GRANT EXECUTE ON OBJECT::mexasafe.read_record TO mexasafe_record_read;
GRANT EXECUTE ON OBJECT::mexasafe.create_record TO mexasafe_record_create;
GRANT EXECUTE ON OBJECT::mexasafe.update_record TO mexasafe_record_update;
GRANT EXECUTE ON OBJECT::mexasafe.delete_record TO mexasafe_record_delete;

COMMIT TRANSACTION;
GO
