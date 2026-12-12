#!/usr/bin/env bash
set -euo pipefail

# This disposable fixture uses synthetic passwords and a temporary CA.
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)
fixture=$(mktemp -d)
container_name="mexasafe-pg-fixture-$(basename "$fixture" | tr '[:upper:]' '[:lower:]')"
image='postgres@sha256:87c8b42f423b45d5247e6aa8fdb2e7762fec164c68a50fe3eb07e7bfcaf4dbcf'
created=false
cleanup() {
    if "$created"; then docker rm -f -v "$container_name" >/dev/null; fi
    rm -rf -- "$fixture"
}
trap cleanup EXIT
cd "$root"

openssl req -x509 -newkey rsa:2048 -sha256 -days 2 -nodes \
    -subj '/CN=Mexasafe disposable PostgreSQL fixture CA' \
    -keyout "$fixture/ca.key" -out "$fixture/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' \
    -keyout "$fixture/server.key" -out "$fixture/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$fixture/extensions"
openssl x509 -req -days 2 -sha256 -in "$fixture/server.csr" -CA "$fixture/ca.pem" \
    -CAkey "$fixture/ca.key" -CAcreateserial -extfile "$fixture/extensions" \
    -out "$fixture/server.pem" >/dev/null 2>&1
openssl x509 -in "$fixture/ca.pem" -outform DER -out "$fixture/ca.der"
printf 'local all all trust\nhostssl all all all scram-sha-256\n' > "$fixture/auth.conf"

docker create --name "$container_name" -e POSTGRES_PASSWORD=synthetic-admin-password \
    -e POSTGRES_DB=mexasafe_fixture -p '127.0.0.1::5432' "$image" sh -c \
    'install -o postgres -g postgres -m 600 /tmp/fixture-server.key /tmp/server.key && exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/fixture-server.pem -c ssl_key_file=/tmp/server.key -c hba_file=/tmp/fixture-auth.conf' >/dev/null
created=true
chmod 644 "$fixture/server.pem" "$fixture/auth.conf"
docker cp "$fixture/server.pem" "$container_name:/tmp/fixture-server.pem"
docker cp "$fixture/server.key" "$container_name:/tmp/fixture-server.key"
docker cp "$fixture/auth.conf" "$container_name:/tmp/fixture-auth.conf"
docker start "$container_name" >/dev/null
for attempt in {1..40}; do
    if docker exec "$container_name" pg_isready -q -h 127.0.0.1 -U postgres -d mexasafe_fixture; then
        break
    fi
    sleep 0.25
done
docker exec "$container_name" pg_isready -h 127.0.0.1 -U postgres -d mexasafe_fixture

docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_fixture \
    < packaging/postgresql/Initialize-Roles.sql
install_gateway() {
    local database="$1"
    for script in Initialize-Gateway.sql Install-Record-Quota.sql Install-Record-History.sql; do
        docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d "$database" < "packaging/postgresql/$script"
    done
}
install_gateway mexasafe_fixture
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_fixture <<'SQL'
INSERT INTO mexasafe.binding VALUES (true, decode(repeat('07',16), 'hex'));
CREATE ROLE fixture_reader LOGIN PASSWORD 'synthetic-reader-password';
CREATE ROLE fixture_writer LOGIN PASSWORD 'synthetic-writer-password';
CREATE ROLE fixture_backup LOGIN PASSWORD 'synthetic-backup-password';
CREATE ROLE fixture_restore LOGIN PASSWORD 'synthetic-restore-password';
GRANT mexasafe_read TO fixture_reader;
GRANT mexasafe_write TO fixture_writer;
GRANT mexasafe_backup TO fixture_backup;
GRANT mexasafe_restore TO fixture_restore;
REVOKE CONNECT ON DATABASE mexasafe_fixture FROM PUBLIC;
GRANT CONNECT ON DATABASE mexasafe_fixture TO fixture_reader, fixture_writer, fixture_backup;
SHOW server_version;
SQL

for database in mexasafe_stage mexasafe_wrong_stage; do
    docker exec "$container_name" createdb -U postgres "$database"
    install_gateway "$database"
    docker exec "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d "$database" \
        -c "REVOKE CONNECT ON DATABASE $database FROM PUBLIC; GRANT CONNECT ON DATABASE $database TO fixture_restore, fixture_reader;"
done
docker exec "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_stage \
    -c "INSERT INTO mexasafe.binding VALUES (true, decode(repeat('07',16), 'hex'));"
docker exec "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_wrong_stage \
    -c "INSERT INTO mexasafe.binding VALUES (true, decode(repeat('08',16), 'hex'));"

docker exec "$container_name" createdb -U postgres mexasafe_mixed
install_gateway mexasafe_mixed
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_mixed <<'SQL'
INSERT INTO mexasafe.binding VALUES (true, decode(repeat('45',16), 'hex'));
REVOKE CONNECT ON DATABASE mexasafe_mixed FROM PUBLIC;
GRANT CONNECT ON DATABASE mexasafe_mixed TO fixture_writer, fixture_backup;
SQL

docker exec "$container_name" createdb -U postgres mexasafe_mixed_restore
install_gateway mexasafe_mixed_restore
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_mixed_restore <<'SQL'
INSERT INTO mexasafe.binding VALUES (true, decode(repeat('45',16), 'hex'));
REVOKE CONNECT ON DATABASE mexasafe_mixed_restore FROM PUBLIC;
GRANT CONNECT ON DATABASE mexasafe_mixed_restore TO fixture_restore, fixture_writer;
SQL

docker exec "$container_name" createdb -U postgres mexasafe_mixed_complete
install_gateway mexasafe_mixed_complete
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_mixed_complete <<'SQL'
INSERT INTO mexasafe.binding VALUES (true, decode(repeat('45',16), 'hex'));
REVOKE CONNECT ON DATABASE mexasafe_mixed_complete FROM PUBLIC;
GRANT CONNECT ON DATABASE mexasafe_mixed_complete TO fixture_restore;
SQL

docker exec "$container_name" createdb -U postgres mexasafe_capacity
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_capacity \
    < packaging/postgresql/Initialize-Gateway.sql
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_capacity <<'SQL'
INSERT INTO mexasafe.binding VALUES (true, decode(repeat('07',16), 'hex'));
INSERT INTO mexasafe.records VALUES (decode(repeat('f1',16), 'hex'), 1, decode(repeat('ab',49), 'hex'));
SQL
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_capacity \
    < packaging/postgresql/Install-Record-Quota.sql
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_capacity \
    < packaging/postgresql/Install-Record-History.sql
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_capacity <<'SQL'
DO $$
BEGIN
    IF (SELECT record_count FROM mexasafe.binding) <> 1
        OR (SELECT body FROM mexasafe.records) <> decode(repeat('ab',49), 'hex')
    THEN
        RAISE EXCEPTION 'Quota migration changed the legacy record';
    END IF;
END
$$;
UPDATE mexasafe.binding SET record_limit = 1, history_limit = 1;
SET ROLE mexasafe_restore;
DO $$
BEGIN
    INSERT INTO mexasafe.records VALUES (decode(repeat('f2',16), 'hex'), 1, decode(repeat('cd',49), 'hex'));
    RAISE EXCEPTION 'The restore role bypassed the quota';
EXCEPTION WHEN SQLSTATE 'MX001' THEN
    NULL;
END
$$;
RESET ROLE;
DELETE FROM mexasafe.records;
REVOKE CONNECT ON DATABASE mexasafe_capacity FROM PUBLIC;
GRANT CONNECT ON DATABASE mexasafe_capacity TO fixture_writer;
SQL

export MEXASAFE_TEST_PG_PORT
MEXASAFE_TEST_PG_PORT=$(docker port "$container_name" 5432/tcp | cut -d: -f2)
export MEXASAFE_TEST_PG_CA="$fixture/ca.der"
export MEXASAFE_TEST_PG_SNAPSHOT="$fixture/server.snapshot"
cargo test -p vault-service --locked --lib postgres_tls_roles_ciphertext_and_session_cancellation -- --ignored
cargo test -p vault-service --locked --lib mixed_backup_binds_server_archive_to_local_checkpoint -- --ignored

docker exec "$container_name" createdb -U postgres mexasafe_audit_fixture
for script in Initialize-AuditRoles.sql Initialize-AuditArchive.sql; do
    docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_audit_fixture < "packaging/postgresql/$script"
done
docker exec -i "$container_name" psql -v ON_ERROR_STOP=1 -U postgres -d mexasafe_audit_fixture <<'SQL'
CREATE ROLE fixture_audit_uploader LOGIN PASSWORD 'synthetic-audit-uploader-password';
CREATE ROLE fixture_audit_other LOGIN PASSWORD 'synthetic-audit-other-password';
CREATE ROLE fixture_audit_reader LOGIN PASSWORD 'synthetic-audit-reader-password';
GRANT mexasafe_audit_writer TO fixture_audit_uploader, fixture_audit_other;
GRANT mexasafe_audit_reader TO fixture_audit_reader;
REVOKE CONNECT ON DATABASE mexasafe_audit_fixture FROM PUBLIC;
GRANT CONNECT ON DATABASE mexasafe_audit_fixture TO fixture_audit_uploader, fixture_audit_other, fixture_audit_reader;
INSERT INTO mexasafe_audit.streams (vault, uploader)
VALUES (decode(repeat('24', 16), 'hex'), 'fixture_audit_uploader'),
       (decode(repeat('25', 16), 'hex'), 'fixture_audit_other');
SQL
cargo test -p vault-service --locked --lib postgres_audit_delivery_commits_verified_segments_and_scopes_uploaders -- --ignored

# Compare opaque rows across an engine dump and restore on the disposable cluster.
docker exec "$container_name" pg_dump -U postgres -d mexasafe_fixture -Fc -f /tmp/mexasafe.dump
docker exec "$container_name" createdb -U postgres mexasafe_restored
docker exec "$container_name" pg_restore --exit-on-error -U postgres -d mexasafe_restored /tmp/mexasafe.dump
row_digest="SELECT encode(sha256(convert_to(string_agg(kind || ':' || encode(id, 'hex') || ':' || revision || ':' || encode(body, 'hex'), ',' ORDER BY kind,id,revision), 'UTF8')), 'hex') FROM (SELECT 'current' AS kind, id, revision, body FROM mexasafe.records UNION ALL SELECT 'history', id, revision, body FROM mexasafe.record_history) AS revisions;"
original=$(docker exec "$container_name" psql -At -v ON_ERROR_STOP=1 -U postgres -d mexasafe_fixture -c "$row_digest")
restored=$(docker exec "$container_name" psql -At -v ON_ERROR_STOP=1 -U postgres -d mexasafe_restored -c "$row_digest")
test -n "$original"
test "$original" = "$restored"
printf 'PostgreSQL dump and restore preserved the encrypted rows.\n'
