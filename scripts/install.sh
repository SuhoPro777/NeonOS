#!/bin/bash
# NeonOS Quick Install Script
set -e
GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'

echo -e "${CYAN}"
cat << 'BANNER'
  ███╗   ██╗███████╗ ██████╗ ███╗   ██╗ ██████╗ ███████╗
  ████╗  ██║██╔════╝██╔═══██╗████╗  ██║██╔═══██╗██╔════╝
  ██╔██╗ ██║█████╗  ██║   ██║██╔██╗ ██║██║   ██║███████╗
  ██║╚██╗██║██╔══╝  ██║   ██║██║╚██╗██║██║   ██║╚════██║
  ██║ ╚████║███████╗╚██████╔╝██║ ╚████║╚██████╔╝███████║
  ╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝
  NeonOS Installer
BANNER
echo -e "${NC}"

NEON_DIR="/opt/neonos"
sudo mkdir -p $NEON_DIR/{bin,security,games,system}

log()  { echo -e "${GREEN}[+]${NC} $1"; }
info() { echo -e "${CYAN}[*]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/.."

info "Installing NeonOS tools..."

# Copy all system tools
cp -r $SCRIPT_DIR/system/* $NEON_DIR/system/ 2>/dev/null || true
cp -r $SCRIPT_DIR/security_tools/* $NEON_DIR/security/ 2>/dev/null || true
cp -r $SCRIPT_DIR/terminal_games/* $NEON_DIR/games/ 2>/dev/null || true
cp $SCRIPT_DIR/userland/hotkey_daemon/neon_hotkeys.py $NEON_DIR/bin/
cp $SCRIPT_DIR/gui/security_overlay/security_panel.py $NEON_DIR/bin/
cp $SCRIPT_DIR/office_tools/text_editor/neonedit.py $NEON_DIR/bin/ 2>/dev/null || true

# Create symlinks
create_link() {
    local src="$1" dst="$2"
    sudo ln -sf "$src" "$dst" 2>/dev/null && chmod +x "$src" || true
}

create_link $NEON_DIR/system/lockdown/lockdown_mode.py   /usr/local/bin/neon-lockdown
create_link $NEON_DIR/system/trust_score/app_trust_score.py /usr/local/bin/neon-trust
create_link $NEON_DIR/system/activity_radar/live_activity_radar.py /usr/local/bin/neon-radar
create_link $NEON_DIR/system/file_check/instant_file_check.py /usr/local/bin/neon-check
create_link $NEON_DIR/bin/security_panel.py              /usr/local/bin/neon-panel
create_link $NEON_DIR/bin/neon_hotkeys.py                /usr/local/bin/neon-hotkeys
create_link $NEON_DIR/security/scanner/portscan.py       /usr/local/bin/neon-scan
create_link $NEON_DIR/security/usb_security/usb_behavior_analyzer.py /usr/local/bin/neon-usb
create_link $NEON_DIR/security/crypto/hash_tool.py       /usr/local/bin/neon-hash
create_link $NEON_DIR/security/forensics/memory_dump.py  /usr/local/bin/neon-memdump
create_link $NEON_DIR/games/snake.py                     /usr/local/bin/neon-snake
create_link $NEON_DIR/games/tetris.py                    /usr/local/bin/neon-tetris
create_link $NEON_DIR/games/chess.py                     /usr/local/bin/neon-chess
create_link $NEON_DIR/games/dungeon.py                   /usr/local/bin/neon-dungeon

log "Installation complete!"
echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗"
echo     "║  NeonOS Ready!                       ║"
echo     "║                                           ║"
echo     "║  Quick commands:                          ║"
echo     "║  neon-lockdown demo    → Lockdown modes   ║"
echo     "║  neon-panel            → Security panel   ║"
echo     "║  neon-radar            → Live monitor     ║"
echo     "║  neon-trust demo       → App trust scores ║"
echo     "║  neon-check <file>     → File security    ║"
echo     "║  neon-hotkeys map      → All hotkeys      ║"
echo -e  "╚══════════════════════════════════════════╝${NC}"
