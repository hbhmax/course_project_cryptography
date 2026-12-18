#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mvn -q dependency:copy-dependencies -DincludeScope=compile
java -cp "target/classes:target/dependency/*" ru.course.server.VaultServer 8080 vault-data
