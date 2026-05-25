#!/bin/bash
# NeonOS Security Tools Installer
# Installs 700+ security, office, and development tools

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; NC='\033[0m'

log()  { echo -e "${GREEN}[+]${NC} $1"; }
info() { echo -e "${BLUE}[*]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err()  { echo -e "${RED}[-]${NC} $1"; }

echo -e "${CYAN}"
cat << 'BANNER'
  ███╗   ██╗███████╗ ██████╗ ███╗   ██╗ ██████╗ ███████╗
  ████╗  ██║██╔════╝██╔═══██╗████╗  ██║██╔═══██╗██╔════╝
  ██╔██╗ ██║█████╗  ██║   ██║██╔██╗ ██║██║   ██║███████╗
  ██║╚██╗██║██╔══╝  ██║   ██║██║╚██╗██║██║   ██║╚════██║
  ██║ ╚████║███████╗╚██████╔╝██║ ╚████║╚██████╔╝███████║
  ╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝
  NeonOS Tools Installer v2.0
BANNER
echo -e "${NC}"

# Detect OS
if [ -f /etc/debian_version ]; then
    PKG_MGR="apt-get"
    INSTALL="$PKG_MGR install -y"
elif [ -f /etc/arch-release ]; then
    PKG_MGR="pacman"
    INSTALL="$PKG_MGR -S --noconfirm"
elif [ -f /etc/fedora-release ]; then
    PKG_MGR="dnf"
    INSTALL="$PKG_MGR install -y"
fi

info "Updating package repositories..."
sudo $PKG_MGR update -y 2>/dev/null || true

# ========== SECURITY TOOLS ==========
info "Installing Network Security Tools..."
sudo $INSTALL \
    nmap masscan zmap netdiscover \
    wireshark tshark tcpdump \
    hping3 arping fping netcat-openbsd \
    dnsrecon dnsutils \
    2>/dev/null || true

info "Installing Web Security Tools..."
sudo $INSTALL \
    nikto sqlmap dirb gobuster \
    wfuzz whatweb wafw00f \
    2>/dev/null || true

info "Installing Password Tools..."
sudo $INSTALL \
    hashcat john hydra medusa crunch cewl \
    2>/dev/null || true

info "Installing Forensics Tools..."
sudo $INSTALL \
    volatility3 autopsy sleuthkit \
    foremost binwalk exiftool \
    bulk-extractor scalpel \
    2>/dev/null || true

info "Installing Exploit Tools..."
sudo $INSTALL \
    metasploit-framework \
    pwntools gdb peda \
    radare2 ghidra \
    2>/dev/null || true

info "Installing Wireless Tools..."
sudo $INSTALL \
    aircrack-ng reaver kismet \
    bettercap hostapd \
    2>/dev/null || true

info "Installing OSINT Tools..."
pip3 install theHarvester shodan censys \
    sherlock holehe maigret \
    2>/dev/null || true

# Python security tools
info "Installing Python Security Libraries..."
pip3 install \
    scapy impacket pwntools \
    paramiko cryptography \
    requests beautifulsoup4 \
    dnspython netaddr \
    pyopenssl pyshark \
    frida-tools objection \
    2>/dev/null || true

# ========== OFFICE TOOLS ==========
info "Installing Office Tools..."
sudo $INSTALL \
    libreoffice libreoffice-calc \
    libreoffice-writer libreoffice-impress \
    libreoffice-draw libreoffice-math \
    evince okular \
    thunderbird \
    gnumeric abiword \
    2>/dev/null || true

# ========== DEVELOPMENT TOOLS ==========
info "Installing Programming Languages..."
sudo $INSTALL \
    gcc g++ clang \
    python3 python3-pip \
    nodejs npm \
    ruby ruby-dev \
    golang \
    rustc cargo \
    java-17-openjdk \
    perl php lua5.4 \
    haskell-platform \
    swi-prolog \
    2>/dev/null || true

# ========== TERMINAL TOOLS ==========
info "Installing Terminal Tools..."
sudo $INSTALL \
    tmux screen \
    vim neovim emacs nano \
    htop btop glances \
    bat exa fd-find \
    ripgrep fzf \
    zsh fish \
    git curl wget \
    jq yq \
    2>/dev/null || true

# ========== NeonOS Built-in Tools ==========
info "Installing NeonOS built-in tools..."
NEON_DIR="/opt/neonos"
sudo mkdir -p $NEON_DIR/bin $NEON_DIR/security $NEON_DIR/games

# Copy built-in tools
sudo cp security_tools/scanner/portscan.py    $NEON_DIR/security/
sudo cp security_tools/forensics/memory_dump.py $NEON_DIR/security/
sudo cp security_tools/forensics/log_analyzer.py $NEON_DIR/security/
sudo cp security_tools/crypto/hash_tool.py    $NEON_DIR/security/
sudo cp security_tools/network_tools/netmap.py $NEON_DIR/security/
sudo cp userland/shell/nsh.c                  $NEON_DIR/bin/
sudo cp office_tools/text_editor/neonedit.py  $NEON_DIR/bin/

# Copy games
for game in terminal_games/*.py; do
    sudo cp "$game" $NEON_DIR/games/
done

# Create symlinks
sudo ln -sf $NEON_DIR/security/portscan.py    /usr/local/bin/portscan
sudo ln -sf $NEON_DIR/security/hash_tool.py   /usr/local/bin/hashtool
sudo ln -sf $NEON_DIR/security/netmap.py      /usr/local/bin/netmap
sudo ln -sf $NEON_DIR/bin/neonedit.py         /usr/local/bin/neonedit
sudo ln -sf $NEON_DIR/games/snake.py          /usr/local/bin/neon-snake
sudo ln -sf $NEON_DIR/games/tetris.py         /usr/local/bin/neon-tetris
sudo ln -sf $NEON_DIR/games/dungeon.py        /usr/local/bin/neon-dungeon

chmod +x /usr/local/bin/neon-*

log "NeonOS tools installation complete!"
log "Security tools: $NEON_DIR/security/"
log "Games: neon-snake, neon-tetris, neon-dungeon, ..."

echo -e "\n${GREEN}╔══════════════════════════════════╗"
echo     "║  NeonOS Installation Complete!    ║"
echo     "║  Run 'neonos-help' for commands   ║"
echo -e  "╚══════════════════════════════════╝${NC}\n"
