#!/usr/bin/env bash
set -euo pipefail
log="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/sld-vscode-test.log"
runner_os="${RUNNER_OS:-$(uname -s)}"
for attempt in 1 2 3; do
  set +e
  if [[ "$runner_os" == "Linux" ]]; then xvfb-run -a npm run test:vscode > "$log" 2>&1;
  else npm run test:vscode > "$log" 2>&1; fi
  status=$?
  set -e
  tail -n 80 "$log" || true
  if [[ "$status" -eq 0 ]]; then exit 0; fi
  if [[ "$attempt" -eq 3 ]] || ! grep -Eiq 'ETIMEDOUT|ECONNRESET|ENETUNREACH|EAI_AGAIN|ENOTFOUND|socket hang up|network is unreachable' "$log"; then exit "$status"; fi
  echo "Transient VS Code download/network failure (attempt $attempt/3); retrying."
  sleep $((attempt * 5))
done
exit 1
