:ON ERROR EXIT

-- Run only in a disposable database initialized by Initialize-Gateway.sql.
SET NOCOUNT ON;
SET IMPLICIT_TRANSACTIONS OFF;
SET XACT_ABORT OFF;

CREATE USER mexasafe_fixture_reader WITHOUT LOGIN;
CREATE USER mexasafe_fixture_creator WITHOUT LOGIN;
CREATE USER mexasafe_fixture_updater WITHOUT LOGIN;
CREATE USER mexasafe_fixture_deleter WITHOUT LOGIN;
ALTER ROLE mexasafe_record_read ADD MEMBER mexasafe_fixture_reader;
ALTER ROLE mexasafe_record_create ADD MEMBER mexasafe_fixture_creator;
ALTER ROLE mexasafe_record_update ADD MEMBER mexasafe_fixture_updater;
ALTER ROLE mexasafe_record_delete ADD MEMBER mexasafe_fixture_deleter;

DECLARE @id binary(16) = CONVERT(binary(16), NEWID());
DECLARE @revision bigint;
DECLARE @denied bit = 0;
-- Structurally sealed synthetic rows for engine permission and revision tests.
DECLARE @first varbinary(49) = 0x4D58524F570001001111111111111111111111111111111111111111111111111111111111111111111111111111111111;
DECLARE @second varbinary(49) = 0x4D58524F570001002222222222222222222222222222222222222222222222222222222222222222222222222222222222;
DECLARE @rows TABLE (revision bigint, value varbinary(560));

EXECUTE AS USER = N'mexasafe_fixture_creator';
BEGIN TRY
    EXEC mexasafe.create_record @id, 0x3234, @revision OUTPUT;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 51002 THROW;
    SET @denied = 1;
END CATCH;
IF @denied <> 1
    THROW 51023, 'Gateway accepted an unsealed record.', 1;
SET @denied = 0;
EXEC mexasafe.create_record @id, @first, @revision OUTPUT;
IF @revision IS NULL OR @revision <> 1
    THROW 51010, 'Create did not report revision 1.', 1;
EXEC mexasafe.create_record @id, @second, @revision OUTPUT;
IF @revision IS NOT NULL
    THROW 51011, 'A duplicate create changed the record.', 1;

BEGIN TRY
    EXEC(N'UPDATE mexasafe.records SET value = 0x3238');
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 229 THROW;
    SET @denied = 1;
END CATCH;
IF @denied <> 1
    THROW 51021, 'Create authority allowed direct table writes.', 1;
REVERT;

EXECUTE AS USER = N'mexasafe_fixture_reader';
INSERT @rows EXEC mexasafe.read_record @id;
IF NOT EXISTS (SELECT 1 FROM @rows WHERE revision = 1 AND value = @first)
    THROW 51012, 'The read did not return the committed record.', 1;
SET @denied = 0;
BEGIN TRY
    EXEC mexasafe.delete_record @id, 1, @revision OUTPUT;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 229 THROW;
    SET @denied = 1;
END CATCH;
IF @denied <> 1
    THROW 51013, 'Read authority allowed delete.', 1;

SET @denied = 0;
BEGIN TRY
    EXEC(N'SELECT record_id FROM mexasafe.records');
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 229 THROW;
    SET @denied = 1;
END CATCH;
IF @denied <> 1
    THROW 51014, 'Read authority allowed direct table access.', 1;
REVERT;

EXECUTE AS USER = N'mexasafe_fixture_updater';
SET @denied = 0;
BEGIN TRANSACTION;
BEGIN TRY
    EXEC mexasafe.update_record @id, 1, @second, @revision OUTPUT;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 51003 THROW;
    SET @denied = 1;
END CATCH;
ROLLBACK TRANSACTION;
IF @denied <> 1
    THROW 51022, 'Update accepted an ambient transaction.', 1;

EXEC mexasafe.update_record @id, 1, @second, @revision OUTPUT;
IF @revision IS NULL OR @revision <> 2
    THROW 51015, 'Update did not report revision 2.', 1;
EXEC mexasafe.update_record @id, 1, @first, @revision OUTPUT;
IF @revision IS NOT NULL
    THROW 51016, 'A stale update changed the record.', 1;
REVERT;

EXECUTE AS USER = N'mexasafe_fixture_deleter';
EXEC mexasafe.delete_record @id, 1, @revision OUTPUT;
IF @revision IS NOT NULL
    THROW 51017, 'A stale delete changed the record.', 1;
EXEC mexasafe.delete_record @id, 2, @revision OUTPUT;
IF @revision IS NULL OR @revision <> 3
    THROW 51018, 'Delete did not report revision 3.', 1;
REVERT;

EXECUTE AS USER = N'mexasafe_fixture_creator';
EXEC mexasafe.create_record @id, @first, @revision OUTPUT;
IF @revision IS NOT NULL
    THROW 51019, 'Create reused a retired record ID.', 1;
REVERT;

EXECUTE AS USER = N'mexasafe_fixture_reader';
DELETE FROM @rows;
INSERT @rows EXEC mexasafe.read_record @id;
IF EXISTS (SELECT 1 FROM @rows)
    THROW 51020, 'Delete left a readable record.', 1;
REVERT;

DELETE mexasafe.records WHERE record_id = @id;
DROP USER mexasafe_fixture_reader;
DROP USER mexasafe_fixture_creator;
DROP USER mexasafe_fixture_updater;
DROP USER mexasafe_fixture_deleter;
PRINT 'SQL Server gateway smoke test passed.';
