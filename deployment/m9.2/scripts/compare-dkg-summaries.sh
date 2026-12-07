#!/usr/bin/env bash
set -euo pipefail

usage() { echo "Usage: $0 P0-summary.env P1-summary.env P2-summary.env" >&2; exit 2; }
[[ $# -eq 3 ]] || usage

read_field() {
  local file="$1" key="$2" value count
  [[ -f "$file" ]] || { echo "ERROR: missing summary: $file" >&2; exit 1; }
  count="$(grep -Ec "^${key}=" "$file" || true)"
  [[ "$count" == "1" ]] || { echo "ERROR: $file must contain exactly one ${key}" >&2; exit 1; }
  value="$(sed -n "s/^${key}=//p" "$file")"
  [[ -n "$value" ]] || { echo "ERROR: empty ${key} in $file" >&2; exit 1; }
  case "$key" in
    ceremony_id|context_hash|group_key_id|transcript_hash|descriptor_vote)
      [[ "$value" =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "ERROR: malformed ${key} in $file" >&2; exit 1; }
      ;;
  esac
  printf '%s' "$value"
}

EXPECTED_PARTY=0
for file in "$@"; do
  party="$(read_field "$file" party_id)"
  [[ "$party" == "$EXPECTED_PARTY" ]] || { echo "ERROR: expected party $EXPECTED_PARTY summary, got $party ($file)" >&2; exit 1; }
  status="$(read_field "$file" status)"
  [[ "$status" == "PASS" ]] || { echo "ERROR: party $party did not report PASS" >&2; exit 1; }
  EXPECTED_PARTY=$((EXPECTED_PARTY + 1))
done

FIELDS=(ceremony_id context_hash group_key_id transcript_hash descriptor_vote)
for field in "${FIELDS[@]}"; do
  v0="$(read_field "$1" "$field")"
  v1="$(read_field "$2" "$field")"
  v2="$(read_field "$3" "$field")"
  [[ "$v0" == "$v1" && "$v1" == "$v2" ]] || {
    printf 'ERROR: parties disagree on %s\nP0=%s\nP1=%s\nP2=%s\n' "$field" "$v0" "$v1" "$v2" >&2
    exit 1
  }
done

printf 'PBTA_M92_THREE_PARTY_DKG_CONSISTENCY: PASS\n'
printf 'ceremony_id=%s\ncontext_hash=%s\ngroup_key_id=%s\ntranscript_hash=%s\ndescriptor_vote=%s\n' \
  "$(read_field "$1" ceremony_id)" "$(read_field "$1" context_hash)" \
  "$(read_field "$1" group_key_id)" "$(read_field "$1" transcript_hash)" \
  "$(read_field "$1" descriptor_vote)"
echo 'Only public DKG metadata was compared. No private key package or share was copied.'
