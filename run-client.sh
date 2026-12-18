#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mvn -q dependency:copy-dependencies -DincludeScope=compile
java -cp "target/classes:target/dependency/*" ru.course.client.VaultClient
