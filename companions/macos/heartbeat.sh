#!/usr/bin/env bash
# macOS Battery Heartbeat Reporter for HomeGuard (open-aot5222zy)
ROUTER_URL="${HOMEGUARD_URL:-http://192.168.1.1:8080/api/heartbeat}"
NAME="$(scutil --get ComputerName 2>/dev/null || hostname -s)"
BATT_LINE="$(pmset -g batt | grep -o '[0-9]\+%.*' || true)"
PCT="$(echo "$BATT_LINE" | grep -o '^[0-9]\+' || echo "null")"
CHARGING="false"
echo "$BATT_LINE" | grep -qiE "charging|AC Power|charged" && CHARGING="true"

curl -fsS -m 3 -X POST "$ROUTER_URL" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"${NAME}\",\"platform\":\"macos\",\"battery\":${PCT},\"charging\":${CHARGING}}" >/dev/null 2>&1 || true
