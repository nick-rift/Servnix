#!/usr/bin/env bash
# Servnix – Installation pruefen (aendert nichts).  ./scripts/doctor.sh [--json]
# Mit sudo werden zusaetzlich Agent-Secrets und Dienste geprueft.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec node server/cli-doctor.js "$@"
