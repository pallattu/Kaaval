#!/usr/bin/env bash
set -euo pipefail

# Separate privileged helper for previewing, saving, verifying, applying,
# monitoring, and restoring host DNS settings (NK-904, NK-911, NK-1000..1003, NK-1007).
#
# Usage:
#   host-dns.sh preview          --service <name> --dns <ip> [--backup-file <path>]
#   host-dns.sh apply            --service <name> --dns <ip> --backup-file <path> [--probe-domain <domain>] [--dry-run]
#   host-dns.sh restore          --service <name> --backup-file <path> [--probe-domain <domain>] [--dry-run]
#   host-dns.sh is-owned         --service <name> --backup-file <path>
#   host-dns.sh restore-if-owned --service <name> --backup-file <path> [--probe-domain <domain>] [--dry-run]
#   host-dns.sh healthcheck      --service <name> --backup-file <path> [--probe-domain <domain>] [--upstream <ip>] [--auto-recover]

ACTION="${1:-}"
shift || true

SERVICE=""
DNS_IP=""
BACKUP_FILE=""
PROBE_DOMAIN="example.com"
UPSTREAM_IP=""
DRY_RUN=0
AUTO_RECOVER=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --service) SERVICE="${2:-}"; shift 2 ;;
    --dns) DNS_IP="${2:-}"; shift 2 ;;
    --backup-file) BACKUP_FILE="${2:-}"; shift 2 ;;
    --probe-domain) PROBE_DOMAIN="${2:-}"; shift 2 ;;
    --upstream) UPSTREAM_IP="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --auto-recover) AUTO_RECOVER=1; shift ;;
    -h|--help)
      sed -n '3,13p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

validate_ip() {
  local ip="$1"
  python3 - "$ip" <<'PY'
import ipaddress, sys
ipaddress.ip_address(sys.argv[1])
PY
}

validate_domain() {
  local domain="$1"
  python3 - "$domain" <<'PY'
import re, sys
d = sys.argv[1].strip(".")
if not d or len(d) > 253 or not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*", d):
    sys.stderr.write(f"Invalid probe domain: '{sys.argv[1]}'\n")
    sys.exit(2)
PY
}

validate_service() {
  local svc="$1"
  if [[ -z "$svc" || "$svc" =~ [^A-Za-z0-9._\ -] ]]; then
    echo "Invalid network service name: '$svc'" >&2
    exit 2
  fi
}

os_kind() {
  uname -s
}

# Echoes structured JSON: {"mode": "auto"|"manual", "servers": ["..."]}
# Exits non-zero if current DNS cannot be read reliably.
read_structured_dns() {
  local svc="$1"
  local os
  os="$(os_kind)"
  local raw
  if [[ "$os" == "Darwin" ]]; then
    if ! raw="$(networksetup -getdnsservers "$svc" 2>&1)"; then
      echo "Failed to read current DNS for macOS service '$svc': $raw" >&2
      return 1
    fi
  else
    if ! command -v resolvectl >/dev/null 2>&1; then
      echo "resolvectl is unavailable; cannot read Linux DNS state safely." >&2
      return 1
    fi
    if ! raw="$(resolvectl dns "$svc" 2>&1)"; then
      echo "Failed to read current DNS for Linux link '$svc': $raw" >&2
      return 1
    fi
  fi
  python3 - "$os" "$raw" <<'PY'
import ipaddress, json, re, sys

os_name = sys.argv[1]
raw = sys.argv[2]

if os_name == "Darwin":
    if "there aren't any dns servers" in raw.lower():
        print(json.dumps({"mode": "auto", "servers": []}))
        sys.exit(0)
    servers = []
    for line in raw.splitlines():
        tok = line.strip()
        if not tok:
            continue
        try:
            ipaddress.ip_address(tok)
        except ValueError:
            sys.stderr.write(f"Unrecognized DNS server output from networksetup: {tok!r}\n")
            sys.exit(1)
        servers.append(tok)
    if not servers:
        sys.stderr.write("Empty DNS output from networksetup.\n")
        sys.exit(1)
    print(json.dumps({"mode": "manual", "servers": servers}))
else:
    servers = []
    matched_any = False
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        # Strip structured display prefix such as "Link 3 (wlan0): 192.0.2.53 2001:db8::53"
        m = re.match(r"^Link\s+\d+\s+\([^)]+\):\s*(.*)$", s)
        if m:
            matched_any = True
            rest = m.group(1).strip()
        elif s.lower().startswith("global:"):
            continue
        else:
            rest = s
        if not rest:
            continue
        for tok in rest.split():
            try:
                ipaddress.ip_address(tok)
            except ValueError:
                sys.stderr.write(f"Unrecognized DNS server token from resolvectl: {tok!r}\n")
                sys.exit(1)
            servers.append(tok)
    if not servers:
        if matched_any or raw.strip() == "":
            print(json.dumps({"mode": "auto", "servers": []}))
        else:
            sys.stderr.write(f"Unable to parse resolvectl output: {raw!r}\n")
            sys.exit(1)
    else:
        print(json.dumps({"mode": "manual", "servers": servers}))
PY
}

# Check if a Linux interface still exists before trying to revert/modify it.
check_service_exists() {
  local svc="$1"
  if [[ "$(os_kind)" == "Darwin" ]]; then
    return 0
  fi
  if ! command -v resolvectl >/dev/null 2>&1; then
    echo "resolvectl is unavailable; cannot manage Linux link '$svc'." >&2
    return 1
  fi
  if command -v ip >/dev/null 2>&1; then
    if ! ip link show "$svc" >/dev/null 2>&1; then
      echo "Original network interface '$svc' no longer exists; leaving other interfaces untouched." >&2
      return 1
    fi
  elif ! resolvectl status "$svc" >/dev/null 2>&1; then
    echo "Original network interface '$svc' is unavailable; leaving other interfaces untouched." >&2
    return 1
  fi
  return 0
}

apply_structured_dns() {
  local svc="$1"
  local mode="$2"
  shift 2
  local os
  os="$(os_kind)"
  if [[ "$os" == "Darwin" ]]; then
    if [[ "$mode" == "auto" ]]; then
      networksetup -setdnsservers "$svc" "Empty"
    else
      networksetup -setdnsservers "$svc" "$@"
    fi
  else
    check_service_exists "$svc" || return 1
    if [[ "$mode" == "auto" ]]; then
      resolvectl revert "$svc"
    else
      resolvectl dns "$svc" "$@"
    fi
  fi
}

# Atomically write JSON backup file with 0600 permissions and fsync.
write_backup_atomic() {
  local path="$1"
  local os="$2"
  local svc="$3"
  local mode="$4"
  local servers_json="$5"
  local applied_dns="$6"
  python3 - "$path" "$os" "$svc" "$mode" "$servers_json" "$applied_dns" <<'PY'
import json, os, sys, tempfile, time

path, os_name, svc, mode, servers_json, applied_dns = sys.argv[1:7]
servers = json.loads(servers_json)
payload = {
    "version": 2,
    "os": os_name,
    "service": svc,
    "mode": mode,
    "servers": servers,
    "applied_dns": applied_dns,
    "created_at": int(time.time()),
}
directory = os.path.dirname(os.path.abspath(path))
os.makedirs(directory, exist_ok=True)
fd, tmp_path = tempfile.mkstemp(prefix=".kaaval-dns-backup-", dir=directory)
try:
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PY
}

# Load backup JSON (or legacy plain-text AUTO / IP list backup).
# Outputs shell-safe lines:
#   SERVICE=<saved_service_or_empty>
#   MODE=auto|manual
#   APPLIED=<ip_or_empty>
#   SERVERS_JSON=["..."]
read_backup() {
  local path="$1"
  python3 - "$path" <<'PY'
import ipaddress, json, re, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    raw = fh.read().strip()

if not raw:
    sys.stderr.write("Backup file is empty.\n")
    sys.exit(1)

if raw.startswith("{"):
    data = json.loads(raw)
    svc = str(data.get("service", "")).strip()
    mode = str(data.get("mode", "auto")).strip().lower()
    if mode not in ("auto", "manual"):
        sys.stderr.write(f"Invalid backup mode: {mode!r}\n")
        sys.exit(1)
    servers = data.get("servers", [])
    if not isinstance(servers, list):
        sys.stderr.write("Invalid backup servers field.\n")
        sys.exit(1)
    for tok in servers:
        ipaddress.ip_address(str(tok))
    if mode == "manual" and not servers:
        sys.stderr.write("Backup mode is manual but servers list is empty.\n")
        sys.exit(1)
    applied = str(data.get("applied_dns", "")).strip()
    if applied:
        ipaddress.ip_address(applied)
else:
    # Legacy plain-text backup (AUTO or space-separated IPs, possibly with "Link N (if):" prefix).
    svc = ""
    applied = ""
    if raw.upper() == "AUTO":
        mode = "auto"
        servers = []
    else:
        cleaned = re.sub(r"^Link\s+\d+\s+\([^)]+\):\s*", "", raw).strip()
        tokens = cleaned.split()
        servers = []
        for tok in tokens:
            ipaddress.ip_address(tok)
            servers.append(tok)
        if not servers:
            mode = "auto"
        else:
            mode = "manual"

print(f"SERVICE\t{svc}")
print(f"MODE\t{mode}")
print(f"APPLIED\t{applied}")
print(f"SERVERS_JSON\t{json.dumps(servers)}")
PY
}

# Verify a DNS lookup succeeds with NOERROR and at least one non-empty answer record.
# If server_ip is empty, uses system resolution.
verify_dns_query() {
  local server_ip="$1"
  local domain="$2"
  if ! command -v dig >/dev/null 2>&1; then
    echo "dig is unavailable; cannot verify DNS resolution safely." >&2
    return 1
  fi
  local out rc
  local args=("+time=3" "+tries=1" "+noall" "+comments" "+answer")
  if [[ -n "$server_ip" ]]; then
    args+=("@${server_ip}")
  fi
  args+=("$domain" "A")
  if out="$(dig "${args[@]}" 2>&1)"; then
    rc=0
  else
    rc=$?
  fi
  if [[ "$rc" -ne 0 ]]; then
    echo "DNS lookup failed (exit $rc) for ${domain}${server_ip:+ via @$server_ip}." >&2
    return 1
  fi
  python3 - "$out" "$domain" "$server_ip" <<'PY'
import re, sys

out, domain, server = sys.argv[1:4]
status_match = re.search(r"status:\s*([A-Z]+)", out)
if status_match:
    status = status_match.group(1)
    if status != "NOERROR":
        sys.stderr.write(f"DNS lookup for {domain}{' via @'+server if server else ''} returned status: {status}\n")
        sys.exit(1)

answer_lines = []
for line in out.splitlines():
    s = line.strip()
    if not s or s.startswith(";"):
        continue
    # Expect "<owner> <ttl> <class> <type> <rdata>" or bare rdata if +short-like mock
    answer_lines.append(s)

if not answer_lines:
    sys.stderr.write(f"DNS lookup for {domain}{' via @'+server if server else ''} returned an empty answer.\n")
    sys.exit(1)
sys.exit(0)
PY
}

# Verify actual configured DNS state matches expected mode & servers.
verify_state_matches() {
  local svc="$1"
  local expected_mode="$2"
  local expected_servers_json="$3"
  local current_json
  current_json="$(read_structured_dns "$svc")" || return 1
  python3 - "$current_json" "$expected_mode" "$expected_servers_json" <<'PY'
import json, sys

cur = json.loads(sys.argv[1])
exp_mode = sys.argv[2]
exp_servers = json.loads(sys.argv[3])

if cur.get("mode") != exp_mode or cur.get("servers") != exp_servers:
    sys.stderr.write(
        f"Configured DNS mismatch: expected ({exp_mode}, {exp_servers}), got ({cur.get('mode')}, {cur.get('servers')})\n"
    )
    sys.exit(1)
PY
}

# Determine ownership: returns 0 (owned), 10 (not-owned), 11 (no-backup), 1 (error).
check_ownership() {
  local fallback_svc="$1"
  local backup="$2"
  if [[ ! -f "$backup" ]]; then
    echo "no-backup"
    return 11
  fi
  local parsed
  parsed="$(read_backup "$backup")" || return 1
  local saved_svc applied
  saved_svc="$(echo "$parsed" | awk -F'\t' '$1=="SERVICE"{print $2}')"
  applied="$(echo "$parsed" | awk -F'\t' '$1=="APPLIED"{print $2}')"
  local target_svc="${saved_svc:-$fallback_svc}"
  if [[ -z "$target_svc" || -z "$applied" ]]; then
    echo "uncertain"
    return 1
  fi
  local cur_json
  if ! cur_json="$(read_structured_dns "$target_svc" 2>/dev/null)"; then
    echo "uncertain"
    return 1
  fi
  if python3 - "$cur_json" "$applied" <<'PY'
import json, sys
cur = json.loads(sys.argv[1])
applied = sys.argv[2]
sys.exit(0 if cur.get("mode") == "manual" and applied in cur.get("servers", []) else 1)
PY
  then
    echo "owned"
    return 0
  else
    echo "not-owned"
    return 10
  fi
}

do_restore() {
  local fallback_svc="$1"
  local backup="$2"
  local dry="$3"
  local require_owned="$4"

  if [[ ! -f "$backup" ]]; then
    echo "No active DNS backup found at '$backup'; leaving current DNS settings unchanged."
    return 0
  fi

  local parsed
  parsed="$(read_backup "$backup")" || return 1
  local saved_svc saved_mode applied saved_servers_json
  saved_svc="$(echo "$parsed" | awk -F'\t' '$1=="SERVICE"{print $2}')"
  saved_mode="$(echo "$parsed" | awk -F'\t' '$1=="MODE"{print $2}')"
  applied="$(echo "$parsed" | awk -F'\t' '$1=="APPLIED"{print $2}')"
  saved_servers_json="$(echo "$parsed" | awk -F'\t' '$1=="SERVERS_JSON"{print $2}')"

  local target_svc="${saved_svc:-$fallback_svc}"
  if [[ -z "$target_svc" ]]; then
    echo "Cannot determine which network service to restore." >&2
    return 1
  fi
  validate_service "$target_svc"

  local target_mode="$saved_mode"
  local target_servers_json="$saved_servers_json"

  if [[ "$require_owned" -eq 1 ]]; then
    local own_rc=0
    check_ownership "$target_svc" "$backup" >/dev/null || own_rc=$?
    if [[ "$own_rc" -eq 10 ]]; then
      echo "Kaaval no longer owns active DNS for '$target_svc'; leaving current manual settings untouched."
      return 0
    elif [[ "$own_rc" -eq 1 ]]; then
      echo "Ownership of active DNS for '$target_svc' is uncertain; keeping service and backup intact." >&2
      return 1
    fi
    # Preserve any extra DNS servers the user added alongside applied_dns.
    if [[ -n "$applied" ]]; then
      local cur_json merged
      if cur_json="$(read_structured_dns "$target_svc" 2>/dev/null)"; then
        merged="$(python3 - "$cur_json" "$applied" "$saved_mode" "$saved_servers_json" <<'PY'
import json, sys
cur = json.loads(sys.argv[1])
applied = sys.argv[2]
saved_mode = sys.argv[3]
saved_servers = json.loads(sys.argv[4])
extras = [s for s in cur.get("servers", []) if s != applied and s not in saved_servers]
if extras:
    combined = list(saved_servers) + extras if saved_mode == "manual" else extras
    print(json.dumps({"mode": "manual", "servers": combined}))
else:
    print(json.dumps({"mode": saved_mode, "servers": saved_servers}))
PY
)"
        target_mode="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["mode"])' "$merged")"
        target_servers_json="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["servers"]))' "$merged")"
      fi
    fi
  fi

  local servers=()
  while IFS= read -r ip_line; do
    [[ -n "$ip_line" ]] && servers+=("$ip_line")
  done < <(python3 -c 'import json,sys; print("\n".join(json.loads(sys.argv[1])))' "$target_servers_json")

  local label="AUTO"
  if [[ "$target_mode" == "manual" ]]; then
    label="${servers[*]}"
  fi

  if [[ "$dry" -eq 1 ]]; then
    echo "[dry-run] Would restore DNS for '$target_svc' to: $label"
    return 0
  fi

  if [[ "$(id -u)" -ne 0 ]]; then
    echo "restore requires elevated privileges (run with sudo)" >&2
    return 1
  fi

  if ! command -v dig >/dev/null 2>&1; then
    echo "dig is unavailable; cannot verify DNS restoration safely." >&2
    return 1
  fi

  if [[ "$target_mode" == "auto" ]]; then
    apply_structured_dns "$target_svc" "auto" || return 1
  else
    apply_structured_dns "$target_svc" "manual" "${servers[@]}" || return 1
  fi

  if ! verify_state_matches "$target_svc" "$target_mode" "$target_servers_json"; then
    echo "Rollback state verification failed for '$target_svc'; keeping backup at '$backup'." >&2
    return 1
  fi

  if ! verify_dns_query "" "$PROBE_DOMAIN"; then
    echo "Restored DNS settings for '$target_svc' to $label, but system lookup failed; keeping backup at '$backup'." >&2
    return 1
  fi

  rm -f "$backup"
  echo "Restored DNS for '$target_svc' to: $label (verified)."
  return 0
}

case "$ACTION" in
  preview)
    validate_service "$SERVICE"
    validate_ip "$DNS_IP"
    echo "Action: set DNS for '$SERVICE' to $DNS_IP"
    if [[ -n "$BACKUP_FILE" ]]; then
      echo "Backup path: $BACKUP_FILE"
    fi
    echo "Current DNS:"
    read_structured_dns "$SERVICE" || echo "(unable to read current DNS)"
    echo "Restore command:"
    echo "  sudo $0 restore --service '$SERVICE' --backup-file '${BACKUP_FILE:-/var/lib/kaaval/dns-backup.json}'"
    ;;
  apply)
    validate_service "$SERVICE"
    validate_ip "$DNS_IP"
    validate_domain "$PROBE_DOMAIN"
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for apply" >&2
      exit 2
    fi
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "[dry-run] Would preflight '$DNS_IP' using '$PROBE_DOMAIN'"
      echo "[dry-run] Would preserve initial DNS backup for '$SERVICE' at '$BACKUP_FILE'"
      echo "[dry-run] Would set DNS for '$SERVICE' to '$DNS_IP'"
      echo "[dry-run] Would verify system resolution and roll back on failure"
      exit 0
    fi
    if [[ "$(id -u)" -ne 0 ]]; then
      echo "apply requires elevated privileges (run with sudo)" >&2
      exit 1
    fi
    if ! command -v dig >/dev/null 2>&1; then
      echo "dig is required to verify DNS before and after apply; aborting without changes." >&2
      exit 1
    fi
    check_service_exists "$SERVICE"

    # 1. Read current DNS strictly before making any changes.
    CURRENT_JSON="$(read_structured_dns "$SERVICE")"
    CUR_MODE="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["mode"])' "$CURRENT_JSON")"
    CUR_SERVERS_JSON="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["servers"]))' "$CURRENT_JSON")"

    # 2. Check existing backup so retries NEVER overwrite original DNS (NK-1000).
    CREATED_BACKUP=0
    if [[ -f "$BACKUP_FILE" ]]; then
      EXISTING="$(read_backup "$BACKUP_FILE")"
      EX_SVC="$(echo "$EXISTING" | awk -F'\t' '$1=="SERVICE"{print $2}')"
      ORIG_MODE="$(echo "$EXISTING" | awk -F'\t' '$1=="MODE"{print $2}')"
      ORIG_SERVERS_JSON="$(echo "$EXISTING" | awk -F'\t' '$1=="SERVERS_JSON"{print $2}')"
      if [[ -n "$EX_SVC" && "$EX_SVC" != "$SERVICE" ]]; then
        echo "Backup '$BACKUP_FILE' already belongs to service '$EX_SVC'; restore it or use a per-service backup path." >&2
        exit 1
      fi
    else
      ORIG_MODE="$CUR_MODE"
      ORIG_SERVERS_JSON="$CUR_SERVERS_JSON"
      CREATED_BACKUP=1
    fi

    # 3. Preflight the target resolver BEFORE modifying system DNS (NK-1001).
    if ! verify_dns_query "$DNS_IP" "$PROBE_DOMAIN"; then
      echo "Preflight failed against $DNS_IP; system DNS was not changed." >&2
      exit 1
    fi

    # 4. Save the original backup atomically if this is the first apply.
    write_backup_atomic "$BACKUP_FILE" "$(os_kind)" "$SERVICE" "$ORIG_MODE" "$ORIG_SERVERS_JSON" "$DNS_IP"

    # 5. Apply DNS and verify BOTH target resolver and system lookup.
    APPLY_OK=1
    if ! apply_structured_dns "$SERVICE" "manual" "$DNS_IP"; then
      APPLY_OK=0
    elif ! verify_dns_query "$DNS_IP" "$PROBE_DOMAIN"; then
      APPLY_OK=0
    elif ! verify_dns_query "" "$PROBE_DOMAIN"; then
      APPLY_OK=0
    fi

    if [[ "$APPLY_OK" -ne 1 ]]; then
      echo "Verification failed after applying $DNS_IP; rolling back '$SERVICE'..." >&2
      ORIG_SERVERS=()
      while IFS= read -r ip_line; do
        [[ -n "$ip_line" ]] && ORIG_SERVERS+=("$ip_line")
      done < <(python3 -c 'import json,sys; print("\n".join(json.loads(sys.argv[1])))' "$ORIG_SERVERS_JSON")
      ROLLBACK_OK=1
      if [[ "$ORIG_MODE" == "auto" ]]; then
        apply_structured_dns "$SERVICE" "auto" || ROLLBACK_OK=0
      else
        apply_structured_dns "$SERVICE" "manual" "${ORIG_SERVERS[@]}" || ROLLBACK_OK=0
      fi
      if [[ "$ROLLBACK_OK" -eq 1 ]] && verify_state_matches "$SERVICE" "$ORIG_MODE" "$ORIG_SERVERS_JSON" && verify_dns_query "" "$PROBE_DOMAIN"; then
        if [[ "$CREATED_BACKUP" -eq 1 ]]; then
          rm -f "$BACKUP_FILE"
        fi
        echo "Rollback succeeded and system DNS resolution was verified." >&2
      else
        echo "Rollback verification failed; backup retained at '$BACKUP_FILE'." >&2
      fi
      exit 1
    fi

    echo "Applied DNS $DNS_IP to '$SERVICE' and verified system lookup (original backup preserved at $BACKUP_FILE)."
    ;;
  restore)
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for restore" >&2
      exit 2
    fi
    validate_domain "$PROBE_DOMAIN"
    if [[ -n "$SERVICE" ]]; then
      validate_service "$SERVICE"
    fi
    do_restore "$SERVICE" "$BACKUP_FILE" "$DRY_RUN" 0
    ;;
  is-owned)
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for is-owned" >&2
      exit 2
    fi
    if [[ -n "$SERVICE" ]]; then
      validate_service "$SERVICE"
    fi
    check_ownership "$SERVICE" "$BACKUP_FILE"
    ;;
  restore-if-owned)
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for restore-if-owned" >&2
      exit 2
    fi
    validate_domain "$PROBE_DOMAIN"
    if [[ -n "$SERVICE" ]]; then
      validate_service "$SERVICE"
    fi
    do_restore "$SERVICE" "$BACKUP_FILE" "$DRY_RUN" 1
    ;;
  healthcheck)
    if [[ -z "$BACKUP_FILE" ]]; then
      echo "--backup-file is required for healthcheck" >&2
      exit 2
    fi
    validate_domain "$PROBE_DOMAIN"
    if [[ -n "$SERVICE" ]]; then
      validate_service "$SERVICE"
    fi
    if [[ -n "$UPSTREAM_IP" ]]; then
      validate_ip "$UPSTREAM_IP"
    fi
    OWN_STATUS="$(check_ownership "$SERVICE" "$BACKUP_FILE" || true)"
    if [[ "$OWN_STATUS" != "owned" ]]; then
      echo "status=$OWN_STATUS"
      exit 0
    fi
    PARSED="$(read_backup "$BACKUP_FILE")"
    SAVED_SVC="$(echo "$PARSED" | awk -F'\t' '$1=="SERVICE"{print $2}')"
    APPLIED_IP="$(echo "$PARSED" | awk -F'\t' '$1=="APPLIED"{print $2}')"
    TARGET_SVC="${SAVED_SVC:-$SERVICE}"
    if verify_dns_query "$APPLIED_IP" "$PROBE_DOMAIN" >/dev/null 2>&1; then
      echo "status=healthy service=$TARGET_SVC dns=$APPLIED_IP"
      exit 0
    fi
    # Distinguish upstream outage from local resolver failure when upstream IP is known.
    if [[ -n "$UPSTREAM_IP" ]] && ! verify_dns_query "$UPSTREAM_IP" "$PROBE_DOMAIN" >/dev/null 2>&1; then
      echo "status=upstream-outage service=$TARGET_SVC dns=$APPLIED_IP upstream=$UPSTREAM_IP"
      echo "Keeping filtering enabled because upstream appears unreachable too." >&2
      exit 3
    fi
    echo "status=local-fault service=$TARGET_SVC dns=$APPLIED_IP"
    if [[ "$AUTO_RECOVER" -eq 1 ]]; then
      echo "Warning: restoring original DNS settings to keep internet access working (filtering suspended until resolver recovers)." >&2
      do_restore "$TARGET_SVC" "$BACKUP_FILE" 0 1
    else
      exit 4
    fi
    ;;
  *)
    echo "Usage: $0 <preview|apply|restore|is-owned|restore-if-owned|healthcheck> ..." >&2
    exit 2
    ;;
esac
