:ON ERROR EXIT

-- Run as an administrator in a disposable, freshly initialized control database.
-- This fixture supplies catalog rows only. Refused plans must never open a backup file.
SET NOCOUNT ON;
SET IMPLICIT_TRANSACTIONS OFF;
SET XACT_ABORT ON;
IF DB_ID() <= 4 OR DATEPART(TZOFFSET, SYSDATETIMEOFFSET()) <> 0
    THROW 51200, 'Run this fixture in the disposable UTC control database.', 1;
DECLARE @versions TABLE (control_version bigint);
INSERT @versions EXEC mexasafe.control_version;
IF (SELECT COUNT(*) FROM @versions) <> 1 OR NOT EXISTS (
    SELECT 1 FROM @versions WHERE control_version = 3
)
    THROW 51208, 'This fixture requires recovery control version 3.', 1;

DECLARE @resource binary(16) = CONVERT(binary(16), NEWID());
DECLARE @suffix varchar(32) = CONVERT(varchar(32), @resource, 2);
DECLARE @source sysname = N'MXBoundarySource_' + @suffix;
DECLARE @target sysname = N'MXBoundaryTarget_' + @suffix;
DECLARE @root nvarchar(220) = N'C:\MXBoundaryMissing_' + @suffix + N'\';
DECLARE @full binary(16) = CONVERT(binary(16), NEWID());
DECLARE @log binary(16) = CONVERT(binary(16), NEWID());
DECLARE @attempt binary(16) = CONVERT(binary(16), NEWID());
DECLARE @database_guid uniqueidentifier = NEWID();
DECLARE @fork uniqueidentifier = NEWID();
DECLARE @before datetime = '2024-12-31T23:59:59.997';
DECLARE @stop datetime = '2025-01-01T00:00:00.000';
DECLARE @stop_unix bigint = 1735689600;

INSERT mexasafe.recovery_routes (
    resource, source_db, backup_sid, recovery_sid, restore_db, backup_root,
    data_logical, log_logical, restore_data, restore_log
)
VALUES (
    @resource, @source, CONVERT(binary(16), NEWID()), SUSER_SID(ORIGINAL_LOGIN()),
    @target, @root, N'synthetic_data', N'synthetic_log', @root + N'data.mdf', @root + N'log.ldf'
);
INSERT mexasafe.backups (
    operation, resource, path, kind, database_guid, recovery_fork,
    first_lsn, last_lsn, end_time
)
VALUES (
    @full, @resource, @root + N'full.bak', 'D', @database_guid, @fork, 10, 20, '2024-12-31T23:59:00'
), (
    @log, @resource, @root + N'log.trn', 'L', @database_guid, @fork, 20, 30, @before
);

IF NOT EXISTS (SELECT 1 FROM mexasafe.backups WHERE operation = @log AND end_time = @before)
    THROW 51201, 'Stored backup metadata lost the fractional timestamp.', 1;

EXEC mexasafe.stage_recovery @resource, @attempt, @stop_unix;
IF EXISTS (SELECT 1 FROM mexasafe.restore_runs WHERE resource = @resource) OR DB_ID(@target) IS NOT NULL
    THROW 51202, 'Recovery planned a log that ended before the stop time.', 1;

UPDATE mexasafe.backups SET end_time = @stop WHERE operation = @log;
SET @attempt = CONVERT(binary(16), NEWID());
EXEC mexasafe.stage_recovery @resource, @attempt, @stop_unix;
IF EXISTS (SELECT 1 FROM mexasafe.restore_runs WHERE resource = @resource) OR DB_ID(@target) IS NOT NULL
    THROW 51203, 'Recovery planned a log that ended at the stop time.', 1;

UPDATE mexasafe.backups SET end_time = @stop WHERE operation = @full;
UPDATE mexasafe.backups SET end_time = DATEADD(second, 1, @stop) WHERE operation = @log;
SET @attempt = CONVERT(binary(16), NEWID());
EXEC mexasafe.stage_recovery @resource, @attempt, @stop_unix;
IF EXISTS (SELECT 1 FROM mexasafe.restore_runs WHERE resource = @resource) OR DB_ID(@target) IS NOT NULL
    THROW 51204, 'Recovery planned a full backup that ended at the stop time.', 1;

-- A route edit must invalidate the already reserved run before it touches media.
DECLARE @redirect sysname = N'MXBoundaryRedirect_' + @suffix;
SET @attempt = CONVERT(binary(16), NEWID());
INSERT mexasafe.restore_runs(operation, resource, route_version, stop_at, full_backup, state)
    SELECT @attempt, resource, route_version, @stop, @full, 1
    FROM mexasafe.recovery_routes WHERE resource = @resource;
INSERT mexasafe.restore_logs(operation, step, backup_id) VALUES (@attempt, 1, @log);
UPDATE mexasafe.recovery_routes SET restore_db = @redirect WHERE resource = @resource;

BEGIN TRY
    EXEC mexasafe.recovery_step @resource, @attempt;
    THROW 51205, 'Recovery accepted a log step after its route changed.', 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 51105 THROW;
END CATCH;
IF NOT EXISTS (SELECT 1 FROM mexasafe.restore_runs WHERE operation = @attempt AND state = 1 AND next_log = 1)
    THROW 51209, 'A stale recovery step changed the reserved run.', 1;

UPDATE mexasafe.restore_runs SET state = 2 WHERE operation = @attempt;
UPDATE mexasafe.recovery_routes SET restore_db = @target WHERE resource = @resource;
BEGIN TRY
    EXEC mexasafe.publish_recovery @resource, @attempt;
    THROW 51206, 'Recovery accepted publication after a route changed and reverted.', 1;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() <> 51107 THROW;
END CATCH;
IF NOT EXISTS (SELECT 1 FROM mexasafe.restore_runs WHERE operation = @attempt AND state = 2)
    OR DB_ID(@target) IS NOT NULL OR DB_ID(@redirect) IS NOT NULL
    THROW 51207, 'Stale recovery publication changed the run or created a database.', 1;

DELETE mexasafe.restore_logs WHERE operation = @attempt;
DELETE mexasafe.restore_runs WHERE operation = @attempt;
DELETE mexasafe.backups WHERE resource = @resource;
DELETE mexasafe.recovery_routes WHERE resource = @resource;
