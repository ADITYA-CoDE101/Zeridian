#!/usr/bin/env bash
set -Eeuo pipefail

error() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

info() {
  printf '\n[+] %s\n' "$*"
}

usage() {
  cat <<'EOF'
Usage: ./setup.sh [--desktop|--no-desktop]

Install Zeridian's required tools on Debian/Ubuntu Linux (amd64 or arm64).
System packages may require sudo access. No target is scanned.

  --desktop      also add the Zeridian launcher to the application menu and Desktop
  --no-desktop   skip the launcher prompt
EOF
}

DESKTOP_CHOICE=""
case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --desktop) DESKTOP_CHOICE="yes" ;;
  --no-desktop) DESKTOP_CHOICE="no" ;;
  "") ;;
  *) usage >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { usage >&2; exit 2; }

[[ "$(uname -s)" == "Linux" ]] || error "This installer supports Debian/Ubuntu Linux only."
[[ -r /etc/os-release ]] || error "Cannot identify this Linux distribution."
# shellcheck disable=SC1091
. /etc/os-release
[[ "${ID:-}" == "debian" || "${ID:-}" == "ubuntu" || " ${ID_LIKE:-} " == *" debian "* ]] \
  || error "This installer requires a Debian/Ubuntu-based distribution."

case "$(uname -m)" in
  x86_64) go_arch=amd64 ;;
  aarch64|arm64) go_arch=arm64 ;;
  *) error "Unsupported CPU architecture: $(uname -m). Supported: amd64, arm64." ;;
esac

if (( EUID == 0 )); then
  apt=(apt-get)
elif command -v sudo >/dev/null 2>&1; then
  apt=(sudo -A apt-get)
else
  error "Install system packages as root or install sudo."
fi

info "Installing system prerequisites with apt"
"${apt[@]}" update
"${apt[@]}" install -y \
  ca-certificates curl git jq dnsutils nmap gobuster ffuf \
  python3 python3-venv pipx build-essential libpcap-dev tar

info "Downloading Go release metadata"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
curl -fsSL 'https://go.dev/dl/?mode=json' -o "$tmpdir/go-releases.json"
go_info=$(python3 - "$tmpdir/go-releases.json" "$go_arch" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as metadata:
    releases = json.load(metadata)
release = next((item for item in releases if item.get("stable")), None)
if release is None:
    raise SystemExit("No stable Go release found in go.dev metadata.")
suffix = f"linux-{sys.argv[2]}.tar.gz"
archive = next((item for item in release["files"] if item["filename"].endswith(suffix)), None)
if archive is None:
    raise SystemExit(f"No Go archive available for {suffix}.")
print(release["version"], archive["filename"], archive["sha256"])
PY
)
read -r go_version go_file go_sha256 <<<"$go_info"
[[ -n "$go_version" && -n "$go_file" && "$go_sha256" =~ ^[0-9a-fA-F]{64}$ ]] \
  || error "Could not determine a valid Go release archive and checksum."

go_root="$HOME/.local/opt/go-${go_version}"
if [[ ! -x "$go_root/bin/go" ]]; then
  info "Downloading and verifying $go_file"
  curl -fL "https://go.dev/dl/$go_file" -o "$tmpdir/$go_file"
  printf '%s  %s\n' "$go_sha256" "$tmpdir/$go_file" | sha256sum --check --status \
    || error "Go archive checksum verification failed."
  mkdir -p "$HOME/.local/opt"
  mkdir "$tmpdir/go"
  tar -xzf "$tmpdir/$go_file" -C "$tmpdir/go" --strip-components=1
  mv "$tmpdir/go" "$go_root"
else
  info "Go $go_version is already installed"
fi

export PATH="$go_root/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
export GOBIN="$HOME/.local/bin"
mkdir -p "$GOBIN"

info "Installing required Go tools"
go_tools=(
  "github.com/owasp-amass/amass/v4/cmd/amass@latest"
  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
)
for tool in "${go_tools[@]}"; do
  go install "$tool"
done

info "Installing dirsearch in an isolated pipx environment"
pipx install --force dirsearch

info "Setup complete"
printf 'Go: %s\n' "$(go version)"
printf 'Tool binaries: %s\n' "$GOBIN"
# Install the `zrdn` launcher on PATH as a symlink to recon.sh
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
ln -sfn "$script_dir/recon.sh" "$HOME/.local/bin/zrdn"
ln -sfn "$script_dir/recon.sh" "$script_dir/zrdn"

ensure_user_bin_on_path() {
  local profile line
  line='export PATH="$HOME/.local/bin:$PATH"'

  for profile in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
    if [[ -e "$profile" ]]; then
      grep -Fqx "$line" "$profile" 2>/dev/null || printf '\n# Added by Zeridian setup\n%s\n' "$line" >> "$profile"
    fi
  done
}

ensure_user_bin_on_path

install_desktop_launcher() {
  local apps_dir="$HOME/.local/share/applications"
  local icons_dir="$HOME/.local/share/icons/hicolor/scalable/apps"
  local icon="$icons_dir/zeridian.svg"
  local entry="$apps_dir/zeridian.desktop"
  local desktop_dir launcher

  mkdir -p "$apps_dir" "$icons_dir"
  if [[ -f "$script_dir/assets/Icon.svg" ]]; then
    install -m 644 "$script_dir/assets/Icon.svg" "$icon"
  else
    error "Desktop icon not found: $script_dir/assets/Icon.svg"
  fi

  launcher=$(readlink -f -- "$script_dir/zrdn-launcher.sh" 2>/dev/null || printf '%s' "$script_dir/zrdn-launcher.sh")
  [[ -f "$launcher" ]] || error "Desktop launcher script not found: $launcher"
  chmod +x "$script_dir/recon.sh" "$launcher"

  cat > "$entry" <<DESKTOP
[Desktop Entry]
Type=Application
Version=1.0
Name=Zeridian
GenericName=Authorized Reconnaissance Framework
Comment=Run authorized reconnaissance from a terminal
Exec="$launcher"
Icon=$icon
Terminal=true
Categories=Network;
Keywords=recon;security;reconnaissance;zeridian;zrdn;
StartupNotify=false
DESKTOP
  chmod 644 "$entry"

  desktop_dir=$(xdg-user-dir DESKTOP 2>/dev/null || true)
  [[ -n "$desktop_dir" ]] || desktop_dir="$HOME/Desktop"
  mkdir -p "$desktop_dir"
  install -m 755 "$entry" "$desktop_dir/zeridian.desktop"
  if command -v gio >/dev/null 2>&1; then
    gio set "$desktop_dir/zeridian.desktop" metadata::trusted true >/dev/null 2>&1 || true
  fi

  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$apps_dir" >/dev/null 2>&1 || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true

  printf 'Menu entry:  %s\n' "$entry"
  printf 'Desktop icon: %s\n' "$desktop_dir/zeridian.desktop"
}

if [[ -z "$DESKTOP_CHOICE" ]]; then
  if [[ -t 0 ]]; then
    read -r -p "Add Zeridian to the application menu and Desktop? [y/N] " reply || reply=""
    [[ "$reply" =~ ^[Yy] ]] && DESKTOP_CHOICE="yes" || DESKTOP_CHOICE="no"
  else
    DESKTOP_CHOICE="no"
    printf '\nNote: non-interactive shell; skipping desktop launcher (use --desktop to add it).\n'
  fi
fi

if [[ "$DESKTOP_CHOICE" == "yes" ]]; then
  info "Installing Zeridian application-menu and Desktop launcher"
  install_desktop_launcher
else
  info "Skipping application-menu and Desktop launcher"
fi

printf 'Run: zrdn --help  (or ./recon.sh --help)\n'
printf 'If zrdn is not found in the current shell, run:\n'
printf '  export PATH="$HOME/.local/bin:$PATH"\n'
