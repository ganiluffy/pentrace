#!/usr/bin/env bash
# PENTRACE installer for Kali Linux.
#
# Installs the security tools with apt (asks for your sudo password), PENTRACE itself with pipx,
# and the Chromium browser for web screenshots. Shows the full plan and asks before changing
# anything.
#
# Usage:  bash install.sh [options]
#   -y, --yes          do not ask for confirmation
#   --with-burp        also install Burp Suite Community (burpsuite)
#   --with-docker      also install Docker (docker.io), for the practice lab
#   --with-seclists    also install SecLists wordlists (large)
#   --dry-run          print what would happen, change nothing
set -euo pipefail
cd "$(dirname "$0")"

YES=0
DRY=0
EXTRA=()
for a in "$@"; do
  case "$a" in
    -y | --yes) YES=1 ;;
    --dry-run) DRY=1 ;;
    --with-burp) EXTRA+=(burpsuite) ;;
    --with-docker) EXTRA+=(docker.io) ;;
    --with-seclists) EXTRA+=(seclists) ;;
    -h | --help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (see: bash install.sh --help)"; exit 2 ;;
  esac
done

if ! grep -qs '^name = "pentrace"' pyproject.toml; then
  echo "Run this from the PENTRACE folder:"
  echo "  git clone <repo-url> pentrace && cd pentrace && bash install.sh"
  exit 1
fi
. /etc/os-release 2>/dev/null || true
if [ "${ID:-}" != "kali" ]; then
  echo "PENTRACE is built for Kali Linux; this is ${PRETTY_NAME:-an unknown system}."
  exit 1
fi
# 'sudo bash install.sh' would install PENTRACE for root instead of you.
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
  echo "Run it without sudo: bash install.sh  (it asks for your sudo password when it needs it)"
  exit 1
fi

BASE=(python3 python3-venv pipx git)
TOOLS=(nmap tshark nuclei ffuf whatweb zaproxy sqlmap)
PDF=(libpango-1.0-0 libpangoft2-1.0-0) # for PDF reports (WeasyPrint)
PKGS=("${BASE[@]}" "${TOOLS[@]}" "${PDF[@]}" "${EXTRA[@]}")

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO=sudo
run() {
  echo "+ $*"
  [ "$DRY" -eq 1 ] || "$@"
}

echo "PENTRACE installer on ${PRETTY_NAME}"
echo
echo "This will:"
echo "  1. apt install: ${PKGS[*]}"
echo "  2. install PENTRACE (this folder) with pipx, plus WeasyPrint (PDF), Playwright (screenshots)"
echo "     and the Anthropic SDK (AI review stays off until you approve each 'pentrace ai' request)"
echo "  3. download Chromium for screenshots (about 150 MB) and the Nuclei templates (nuclei -ut)"
echo "Downloads several hundred MB (ZAP and its Java runtime are the largest)."
echo "Use these tools only against systems you are authorized to test."
echo
if [ "$DRY" -eq 0 ] && [ "$YES" -eq 0 ]; then
  read -r -p "Continue? [y/N] " ok
  [[ "$ok" =~ ^[Yy]$ ]] || { echo "Nothing was changed."; exit 1; }
fi

run $SUDO apt-get update

# Packages this distribution does not carry are skipped instead of failing the whole install.
avail=()
missing=()
for p in "${PKGS[@]}"; do
  if apt-cache show "$p" >/dev/null 2>&1; then avail+=("$p"); else missing+=("$p"); fi
done

# TShark asks whether non-root users may capture live traffic. PENTRACE only reads capture
# files, so answer "no" up front instead of stopping at an interactive prompt.
if [ "$DRY" -eq 0 ]; then
  echo "wireshark-common wireshark-common/install-setuid boolean false" | $SUDO debconf-set-selections
fi
[ "${#avail[@]}" -gt 0 ] && run $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "${avail[@]}"

# Kali does not start services after installing them; Docker must run for the practice lab.
if [[ " ${avail[*]} " == *" docker.io "* ]]; then
  run $SUDO systemctl enable --now docker
fi

if [ "$DRY" -eq 0 ] && ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 12))'; then
  echo "PENTRACE needs Python 3.12 or newer; this system has $(python3 -V)."
  echo "Update Kali first: sudo apt update && sudo apt full-upgrade"
  exit 1
fi

run pipx install --force .
run pipx inject pentrace weasyprint anthropic
run pipx inject --include-apps pentrace playwright # puts 'playwright' in ~/.local/bin
run pipx ensurepath
export PATH="$HOME/.local/bin:$PATH"

# --with-deps adds Chromium's system libraries with apt; Playwright may not list Kali as supported,
# so fall back to the browser alone (Kali already has most of those libraries).
run playwright install --with-deps chromium || run playwright install chromium ||
  echo "Chromium not installed (network?). Run 'playwright install chromium' later."

if command -v nuclei >/dev/null 2>&1; then
  run nuclei -ut -silent || echo "Nuclei templates not updated (network?). Run 'nuclei -ut' later."
fi

echo
[ "$DRY" -eq 0 ] && pentrace doctor || true
if [ "${#missing[@]}" -gt 0 ]; then
  echo "Not available from this system's repositories (skipped): ${missing[*]}"
  echo "'pentrace doctor' shows where to get them."
  [ "$DRY" -eq 1 ] && echo "(Dry run: checked against the current package lists; a real run refreshes them first.)"
fi
echo
echo "Done. Open a new terminal (if 'pentrace' is not found, log out and back in), then:"
echo "  pentrace              terminal interface (menus for every feature)"
echo "  pentrace dashboard    web dashboard and reports - opens a private link in your browser"
if command -v docker >/dev/null 2>&1; then
  echo "Practice lab (OWASP Juice Shop, only reachable from this machine):"
  echo "  sudo docker run -d --rm --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop"
fi
