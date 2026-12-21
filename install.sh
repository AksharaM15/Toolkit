#!/usr/bin/env bash
# Analyst workstation installer ONLY.
# NEVER run install.sh on a suspected compromised Linux target host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${TOOLKIT_BIN_DIR:-$HOME/.local/bin}"

echo "=== Linux Host Forensics Toolkit (Workstation Setup) ==="
echo "[!] Reminder: Install ONLY on your clean analyst workstation, never on a suspect server."

if ! command -v python3 >/dev/null 2>&1; then
  echo "[!] python3 (>=3.11) is required on the workstation." >&2
  exit 1
fi

if ! python3 -c "import cryptography, jcs, yaml" >/dev/null 2>&1; then
  if python3 -m pip --version >/dev/null 2>&1; then
    echo "[*] Installing Python dependencies..."
    python3 -m pip install --user -e "$SCRIPT_DIR" || \
      python3 -m pip install --user --break-system-packages -e "$SCRIPT_DIR"
  elif python3 -c "import cryptography, yaml" >/dev/null 2>&1; then
    echo "[*] Using system cryptography + PyYAML (pip unavailable; using built-in canonical JSON fallback)."
  elif python3 -c "import cryptography" >/dev/null 2>&1; then
    echo "[*] Using system cryptography (pip/PyYAML unavailable; using built-in JSON fallbacks)."
  else
    echo "[!] Missing 'cryptography' and 'pip'. Install python3-pip / python-cryptography first." >&2
    exit 1
  fi
fi

if command -v gcc >/dev/null 2>&1; then
  echo "[*] Building static target collector (collector-c/bin/toolkit-collect-static)..."
  make -C "$SCRIPT_DIR/collector-c" all static bench-static test-helpers
else
  echo "[!] gcc not found; skipping C collector build." >&2
fi

mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/toolkit" <<EOF
#!/usr/bin/env bash
exec python3 "$SCRIPT_DIR/cli.py" "\$@"
EOF
chmod +x "$BIN_DIR/toolkit"
chmod +x "$SCRIPT_DIR/cli.py"

echo "[+] Installed CLI launcher: $BIN_DIR/toolkit"
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo "[!] Add $BIN_DIR to your PATH (e.g. export PATH=\"$BIN_DIR:\$PATH\")"
    ;;
esac

echo "[*] Running workstation health check (toolkit doctor)..."
"$BIN_DIR/toolkit" doctor
echo "[+] Workstation ready. Try: toolkit --help"
