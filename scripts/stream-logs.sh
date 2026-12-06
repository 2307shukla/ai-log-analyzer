#!/usr/bin/env bash
# Ships new lines of a log file to a workspace's live stream, in batches of up to BATCH_LINES lines
# or every 2 seconds, whichever comes first.
#   LOG_ANALYZER_URL=https://your-app.example.com LOG_ANALYZER_KEY=lak_... ./scripts/stream-logs.sh /var/log/auth.log
# The key comes from the workspace page (Live stream -> Create ingest key). Keep it secret.
set -euo pipefail
FILE="${1:?usage: stream-logs.sh FILE}"
URL="${LOG_ANALYZER_URL:?set LOG_ANALYZER_URL}"
KEY="${LOG_ANALYZER_KEY:?set LOG_ANALYZER_KEY}"
BATCH="${BATCH_LINES:-200}"
buffer=()

send() {
  (( ${#buffer[@]} )) || return 0
  printf '%s\n' "${buffer[@]}" | curl -fsS -X POST "$URL/api/ingest" \
    -H "Authorization: Bearer $KEY" -H "Content-Type: text/plain" --data-binary @- >/dev/null \
    || echo "send failed; dropped ${#buffer[@]} lines" >&2
  buffer=()
}

tail -n 0 -F "$FILE" | while true; do
  if IFS= read -r -t 2 line; then
    buffer+=("$line")
    (( ${#buffer[@]} >= BATCH )) && send
  else
    send
  fi
done
