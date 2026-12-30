#!/usr/bin/env bash
# Interactive desktop front-end for Zeridian.
# Opened by the application-menu / Desktop launcher created by setup.sh.
set -uo pipefail

self=$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")
dir=$(cd -- "$(dirname -- "$self")" && pwd -P)
recon="$dir/recon.sh"
[[ -f "$recon" ]] || { printf 'recon.sh not found next to %s\n' "$self" >&2; read -r -p "Press Enter to close..." _; exit 1; }

clear 2>/dev/null || true
bash "$recon" --help
printf '\n'
printf 'Only scan systems you own or have explicit permission to test.\n'
printf 'Modes: passive and quick send benign requests; active and full send attack payloads.\n\n'

read -r -p "Target domain (blank to exit): " target
[[ -z "$target" ]] && exit 0

read -r -p "Mode [passive|quick|active|full] (default: quick): " mode
mode=${mode:-quick}

args=("$target" -m "$mode")
read -r -p "Scope allow-list file (optional, blank to skip): " inscope
[[ -n "$inscope" ]] && args+=(--inscope "$inscope")
read -r -p "Scope deny-list file (optional, blank to skip): " outscope
[[ -n "$outscope" ]] && args+=(--outscope "$outscope")

printf '\n'
bash "$recon" "${args[@]}"
status=$?

printf '\n'
read -r -p "Zeridian finished (exit $status). Press Enter to close..." _
exit "$status"
