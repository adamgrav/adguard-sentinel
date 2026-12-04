#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
temporary_directory="$(mktemp -d)"
trap 'rm -rf -- "$temporary_directory"' EXIT

# An optional argument names an already-built binary to check instead.
if (($#)); then
  binary=("$1")
else
  binary=(cargo run --quiet --locked -p sentinel-cli --)
fi

"${binary[@]}" print-schema config --version 1 > "$temporary_directory/config-v1.schema.json"
"${binary[@]}" print-schema run-report --version 1 > "$temporary_directory/run-report-v1.schema.json"
"${binary[@]}" print-schema state --version 1 > "$temporary_directory/state-v1.sql"
"${binary[@]}" print-schema state --version 2 > "$temporary_directory/state-v2.sql"
"${binary[@]}" print-schema state --version 3 > "$temporary_directory/state-v3.sql"

diff -u -- "$repository_root/schemas/config-v1.schema.json" "$temporary_directory/config-v1.schema.json"
diff -u -- "$repository_root/schemas/run-report-v1.schema.json" "$temporary_directory/run-report-v1.schema.json"
diff -u -- "$repository_root/schemas/state-v1.sql" "$temporary_directory/state-v1.sql"
diff -u -- "$repository_root/schemas/state-v2.sql" "$temporary_directory/state-v2.sql"
diff -u -- "$repository_root/schemas/state-v3.sql" "$temporary_directory/state-v3.sql"
