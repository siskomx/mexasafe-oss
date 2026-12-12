:ON ERROR EXIT

-- Run as the SQL administrator in a new, dedicated Mexasafe control database.
-- Keep institutional signing keys and database master keys outside this script.
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF DB_ID() <= 4 OR SCHEMA_ID(N'mexasafe') IS NOT NULL
    THROW 51100, 'Select a fresh Mexasafe SQL Server control database.', 1;

EXEC(N'CREATE SCHEMA mexasafe AUTHORIZATION dbo');
CREATE ROLE mexasafe_backup_executor AUTHORIZATION dbo;
CREATE ROLE mexasafe_recovery_executor AUTHORIZATION dbo;

CREATE TABLE mexasafe.recovery_routes (
    resource binary(16) PRIMARY KEY,
    route_version rowversion NOT NULL,
    source_db sysname NOT NULL UNIQUE,
    backup_sid varbinary(85) NOT NULL UNIQUE,
    recovery_sid varbinary(85) NOT NULL UNIQUE,
    restore_db sysname NOT NULL UNIQUE,
    backup_root nvarchar(220) NOT NULL,
    data_logical sysname NOT NULL,
    log_logical sysname NOT NULL,
    restore_data nvarchar(260) NOT NULL UNIQUE,
    restore_log nvarchar(260) NOT NULL UNIQUE,
    CHECK (source_db <> restore_db AND restore_data <> restore_log AND backup_sid <> recovery_sid),
    CHECK (LEN(backup_root) >= 4 AND SUBSTRING(backup_root,2,2) = N':\' AND RIGHT(backup_root,1) = N'\'),
    CHECK (SUBSTRING(restore_data,2,2) = N':\' AND SUBSTRING(restore_log,2,2) = N':\')
);
CREATE TABLE mexasafe.backups (
    operation binary(16) PRIMARY KEY,
    resource binary(16) NOT NULL REFERENCES mexasafe.recovery_routes(resource),
    path nvarchar(260) NOT NULL UNIQUE,
    kind char(1) NOT NULL CHECK (kind IN ('D','L')),
    database_guid uniqueidentifier NOT NULL,
    recovery_fork uniqueidentifier NOT NULL,
    first_lsn numeric(25,0) NOT NULL,
    last_lsn numeric(25,0) NOT NULL,
    end_time datetime NOT NULL
);
CREATE TABLE mexasafe.restore_runs (
    operation binary(16) PRIMARY KEY,
    resource binary(16) NOT NULL UNIQUE REFERENCES mexasafe.recovery_routes(resource),
    route_version binary(8) NOT NULL,
    stop_at datetime NOT NULL,
    full_backup binary(16) NOT NULL REFERENCES mexasafe.backups(operation),
    next_log int NOT NULL DEFAULT(1),
    state tinyint NOT NULL CHECK (state BETWEEN 0 AND 3)
);
CREATE TABLE mexasafe.restore_logs (
    operation binary(16) NOT NULL REFERENCES mexasafe.restore_runs(operation),
    step int NOT NULL,
    backup_id binary(16) NOT NULL REFERENCES mexasafe.backups(operation),
    PRIMARY KEY (operation, step)
);
GO

CREATE PROCEDURE mexasafe.control_version
AS
BEGIN
    SET NOCOUNT ON;
    SELECT CONVERT(bigint, 3);
END;
GO

-- Sign this procedure with the dedicated backup module certificate. Its login
-- has BACKUP DATABASE/BACKUP LOG in the configured source databases and can
-- verify backup media. Its msdb user can SELECT dbo.backupset.
CREATE PROCEDURE mexasafe.backup_one
    @resource varbinary(16), @operation varbinary(16), @kind bigint
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0 OR DATALENGTH(@resource) <> 16 OR DATALENGTH(@operation) <> 16
        OR @kind NOT IN (1, 2) OR DATEPART(TZOFFSET, SYSDATETIMEOFFSET()) <> 0
    BEGIN
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;

    DECLARE @source sysname, @root nvarchar(220), @route_version binary(8);
    SELECT @source = source_db, @root = backup_root, @route_version = route_version
        FROM mexasafe.recovery_routes
        WHERE resource = @resource AND backup_sid = SUSER_SID(ORIGINAL_LOGIN());
    IF DB_ID(@source) <= 4 OR DB_ID(@source) IS NULL OR DB_ID(@source) = DB_ID()
        OR DATABASEPROPERTYEX(@source, 'Recovery') <> 'FULL'
        OR EXISTS (SELECT 1 FROM mexasafe.backups WHERE operation = @operation)
    BEGIN
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;

    DECLARE @id varchar(32) = CONVERT(varchar(32), @operation, 2);
    DECLARE @filename nvarchar(260) = @root + @id + IIF(@kind = 1, N'.bak', N'.trn');
    DECLARE @label nvarchar(128) = N'Mexasafe-' + @id;
    IF @kind = 1
        BACKUP DATABASE @source TO DISK = @filename WITH NOINIT, CHECKSUM, NAME = @label;
    ELSE
        BACKUP LOG @source TO DISK = @filename WITH NOINIT, CHECKSUM, NAME = @label;

    RESTORE VERIFYONLY FROM DISK = @filename WITH FILE = 1, CHECKSUM;

    INSERT mexasafe.backups (operation, resource, path, kind, database_guid,
                            recovery_fork, first_lsn, last_lsn, end_time)
      SELECT @operation, @resource, @filename, type, database_guid, last_recovery_fork_guid,
             first_lsn, last_lsn,
             CASE WHEN type = 'L' THEN last_valid_restore_time ELSE backup_finish_date END
      FROM msdb.dbo.backupset
      WHERE name = @label AND database_name = @source
        AND type = IIF(@kind = 1, 'D', 'L') AND position = 1 AND has_backup_checksums = 1
        AND is_damaged = 0 AND first_recovery_fork_guid = last_recovery_fork_guid
        AND (type = 'D' OR last_valid_restore_time IS NOT NULL)
        AND EXISTS (
            SELECT 1 FROM mexasafe.recovery_routes WITH (HOLDLOCK)
            WHERE resource = @resource AND route_version = @route_version
        );
    IF @@ROWCOUNT <> 1
        THROW 51101, 'The native backup record could not be confirmed.', 1;
    SELECT CONVERT(bigint, 1);
END;
GO

-- Sign the recovery procedures with a separate certificate. Its login can
-- restore the named recovery targets. Runtime logins only execute these modules.
CREATE PROCEDURE mexasafe.stage_recovery
    @resource varbinary(16), @operation varbinary(16), @unix_seconds bigint
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0 OR DATALENGTH(@resource) <> 16 OR DATALENGTH(@operation) <> 16
        OR @unix_seconds NOT BETWEEN 1 AND 253402300799 OR DATEPART(TZOFFSET,SYSDATETIMEOFFSET()) <> 0
    BEGIN
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;
    DECLARE @at datetime = DATEADD(second, CONVERT(int, @unix_seconds % 86400),
        DATEADD(day, CONVERT(int, @unix_seconds / 86400), CONVERT(datetime,'19700101',112)));
    DECLARE @restore sysname, @source sysname, @data sysname, @log sysname,
            @data_path nvarchar(260), @log_path nvarchar(260), @route_version binary(8);
    SELECT @restore = restore_db, @source = source_db, @data = data_logical, @log = log_logical,
        @data_path = restore_data, @log_path = restore_log, @route_version = route_version
        FROM mexasafe.recovery_routes WHERE resource = @resource AND recovery_sid = SUSER_SID(ORIGINAL_LOGIN());
    IF @restore IS NULL OR DB_ID(@restore) IS NOT NULL OR @restore = @source
        OR @restore IN (N'master',N'model',N'msdb',N'tempdb') OR @at > SYSUTCDATETIME()
        OR EXISTS (SELECT 1 FROM mexasafe.restore_runs WHERE resource = @resource)
    BEGIN
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;

    DECLARE @full binary(16), @full_file nvarchar(260), @next_lsn numeric(25,0),
            @database_guid uniqueidentifier, @fork uniqueidentifier;
    SELECT TOP(1) @full = operation, @full_file = path, @next_lsn = last_lsn,
        @database_guid = database_guid, @fork = recovery_fork
        FROM mexasafe.backups
        WHERE resource = @resource AND kind = 'D' AND end_time < @at
        ORDER BY end_time DESC, last_lsn DESC;
    IF @full IS NULL
    BEGIN
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;

    DECLARE @plan TABLE (step int PRIMARY KEY, backup_id binary(16) NOT NULL UNIQUE);
    DECLARE @step int = 1, @backup binary(16), @end datetime, @last numeric(25,0);
    WHILE @step <= 128
    BEGIN
        SET @backup = NULL;
        SELECT TOP(1) @backup = operation, @end = end_time, @last = last_lsn
            FROM mexasafe.backups WHERE resource = @resource AND kind = 'L'
                AND database_guid = @database_guid AND recovery_fork = @fork
                AND first_lsn <= @next_lsn AND last_lsn > @next_lsn
            ORDER BY last_lsn, end_time;
        IF @backup IS NULL BREAK;
        INSERT @plan VALUES (@step, @backup);
        IF @end > @at BREAK;
        SET @next_lsn = @last;
        SET @step += 1;
    END;
    IF @backup IS NULL OR @step > 128 OR @end <= @at
    BEGIN
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;

    BEGIN TRANSACTION;
    INSERT mexasafe.restore_runs(operation, resource, route_version, stop_at, full_backup, state)
        SELECT @operation, @resource, @route_version, @at, @full, 0
        FROM mexasafe.recovery_routes WITH (UPDLOCK,HOLDLOCK)
        WHERE resource = @resource AND route_version = @route_version;
    IF @@ROWCOUNT <> 1
    BEGIN
        ROLLBACK TRANSACTION;
        SELECT CONVERT(bigint, 0);
        RETURN;
    END;
    INSERT mexasafe.restore_logs(operation, step, backup_id)
        SELECT @operation, step, backup_id FROM @plan;
    COMMIT TRANSACTION;

    DECLARE @restore_sql nvarchar(max) = N'RESTORE DATABASE @db FROM DISK = @media
        WITH FILE = 1, NORECOVERY, CHECKSUM, STOPAT = @time, MOVE '
        + N'N' + NCHAR(39) + REPLACE(@data, NCHAR(39), NCHAR(39) + NCHAR(39)) + NCHAR(39)
        + N' TO N' + NCHAR(39) + REPLACE(@data_path, NCHAR(39), NCHAR(39) + NCHAR(39)) + NCHAR(39)
        + N', MOVE N' + NCHAR(39) + REPLACE(@log, NCHAR(39), NCHAR(39) + NCHAR(39)) + NCHAR(39)
        + N' TO N' + NCHAR(39) + REPLACE(@log_path, NCHAR(39), NCHAR(39) + NCHAR(39)) + NCHAR(39);
    EXEC sys.sp_executesql @restore_sql, N'@db sysname,@media nvarchar(260),@time datetime',
        @db = @restore, @media = @full_file, @time = @at;
    IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE name = @restore AND state_desc = 'RESTORING')
        THROW 51102, 'The full backup did not stage a restoring database.', 1;
    UPDATE run SET state = 1
        FROM mexasafe.restore_runs AS run
        JOIN mexasafe.recovery_routes AS route WITH (HOLDLOCK)
            ON route.resource = run.resource AND route.route_version = run.route_version
        WHERE run.operation = @operation AND run.state = 0;
    IF @@ROWCOUNT <> 1 THROW 51103, 'Recovery stage or route changed.', 1;
    SELECT CONVERT(bigint, 1);
END;
GO

CREATE PROCEDURE mexasafe.recovery_step @resource varbinary(16), @operation varbinary(16)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0 OR DATALENGTH(@resource) <> 16 OR DATALENGTH(@operation) <> 16
        THROW 51104, 'Invalid recovery scope.', 1;

    DECLARE @step int, @restore sysname, @stop datetime, @file nvarchar(260);
    BEGIN TRANSACTION;
    SELECT @step = run.next_log, @restore = route.restore_db, @stop = run.stop_at, @file = media.path
        FROM mexasafe.restore_runs AS run WITH (UPDLOCK,HOLDLOCK)
        JOIN mexasafe.recovery_routes AS route WITH (HOLDLOCK)
            ON route.resource = run.resource AND route.route_version = run.route_version
        JOIN mexasafe.restore_logs AS queued_log ON queued_log.operation = run.operation AND queued_log.step = run.next_log
        JOIN mexasafe.backups AS media ON media.operation = queued_log.backup_id
        WHERE run.operation = @operation AND run.resource = @resource AND run.state = 1
            AND route.recovery_sid = SUSER_SID(ORIGINAL_LOGIN())
            AND media.resource = @resource AND media.kind = 'L';
    IF @file IS NULL
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 51105, 'Recovery step is unavailable.', 1;
    END;
    UPDATE mexasafe.restore_runs SET state = 0 WHERE operation = @operation AND state = 1;
    IF @@ROWCOUNT <> 1 THROW 51103, 'Recovery stage or route changed.', 1;
    COMMIT TRANSACTION;

    RESTORE LOG @restore FROM DISK = @file WITH FILE = 1, NORECOVERY, CHECKSUM, STOPAT = @stop;
    IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE name = @restore AND state_desc = 'RESTORING')
        THROW 51106, 'The log did not leave the database staged.', 1;
    DECLARE @more bit = IIF(EXISTS(SELECT 1 FROM mexasafe.restore_logs
        WHERE operation = @operation AND step = @step + 1), 1, 0);
    UPDATE run SET next_log = @step + 1, state = IIF(@more = 1, 1, 2)
        FROM mexasafe.restore_runs AS run
        JOIN mexasafe.recovery_routes AS route WITH (HOLDLOCK)
            ON route.resource = run.resource AND route.route_version = run.route_version
        WHERE run.operation = @operation AND run.state = 0 AND run.next_log = @step;
    IF @@ROWCOUNT <> 1 THROW 51103, 'Recovery stage or route changed.', 1;
    SELECT CONVERT(bigint, IIF(@more = 1, 1, 2));
END;
GO

CREATE PROCEDURE mexasafe.publish_recovery @resource varbinary(16), @operation varbinary(16)
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;
    IF @@TRANCOUNT <> 0 OR (@@OPTIONS & 2) <> 0 OR DATALENGTH(@resource) <> 16 OR DATALENGTH(@operation) <> 16
        THROW 51104, 'Invalid recovery scope.', 1;

    DECLARE @restore sysname;
    BEGIN TRANSACTION;
    SELECT @restore = route.restore_db
        FROM mexasafe.restore_runs AS run WITH (UPDLOCK,HOLDLOCK)
        JOIN mexasafe.recovery_routes AS route WITH (HOLDLOCK)
            ON route.resource = run.resource AND route.route_version = run.route_version
        WHERE run.operation = @operation AND run.resource = @resource AND run.state = 2
            AND route.recovery_sid = SUSER_SID(ORIGINAL_LOGIN());
    IF @restore IS NULL
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 51107, 'Recovery publication is unavailable.', 1;
    END;
    UPDATE mexasafe.restore_runs SET state = 0 WHERE operation = @operation AND state = 2;
    IF @@ROWCOUNT <> 1 THROW 51103, 'Recovery stage or route changed.', 1;
    COMMIT TRANSACTION;

    RESTORE DATABASE @restore WITH RECOVERY;
    IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE name = @restore AND state_desc = 'ONLINE')
        THROW 51108, 'The restored database is not online.', 1;
    UPDATE run SET state = 3
        FROM mexasafe.restore_runs AS run
        JOIN mexasafe.recovery_routes AS route WITH (HOLDLOCK)
            ON route.resource = run.resource AND route.route_version = run.route_version
        WHERE run.operation = @operation AND run.state = 0;
    IF @@ROWCOUNT <> 1 THROW 51103, 'Recovery stage or route changed.', 1;
    SELECT CONVERT(bigint, 1);
END;
GO

GRANT EXECUTE ON mexasafe.control_version TO mexasafe_backup_executor, mexasafe_recovery_executor;
GRANT EXECUTE ON mexasafe.backup_one TO mexasafe_backup_executor;
GRANT EXECUTE ON mexasafe.stage_recovery TO mexasafe_recovery_executor;
GRANT EXECUTE ON mexasafe.recovery_step TO mexasafe_recovery_executor;
GRANT EXECUTE ON mexasafe.publish_recovery TO mexasafe_recovery_executor;
GO
