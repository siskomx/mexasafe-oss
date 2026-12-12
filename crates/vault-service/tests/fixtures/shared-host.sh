#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"

openssl req -x509 -newkey rsa:2048 -sha256 -days 2 -nodes \
    -subj '/CN=Mexasafe disposable shared host fixture CA' \
    -keyout ca.key -out ca.pem >/dev/null 2>&1
openssl x509 -in ca.pem -outform DER -out ca.der
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > extensions

for name in host alternate; do
    openssl req -new -newkey rsa:2048 -nodes -subj '/CN=localhost' \
        -keyout "$name.key" -out "$name.csr" >/dev/null 2>&1
    openssl x509 -req -days 2 -sha256 -in "$name.csr" -CA ca.pem \
        -CAkey ca.key -CAcreateserial -extfile extensions -out "$name.pem" >/dev/null 2>&1
    openssl x509 -in "$name.pem" -outform DER -out "$name.der"
    openssl pkcs12 -export -inkey "$name.key" -in "$name.pem" -certfile ca.pem \
        -out "$name.p12" -passout pass:fixture-only
done

cd "$root"
MEXASAFE_SHARED_HOST_FIXTURE="$fixture" cargo test --locked -p vault-service --test shared_host -- --ignored
