#!/usr/bin/env bash
# install-deps.sh — install every tool apex-recon can use.
# Safe to re-run. Installs Go tools to $(go env GOPATH)/bin, py tools via pipx,
# and clones SecLists to ~/SecLists.
set -u

BOLD='\033[1m'; GRN='\033[38;5;114m'; YEL='\033[38;5;221m'; RED='\033[38;5;203m'
CYN='\033[38;5;80m'; GRY='\033[38;5;245m'; RST='\033[0m'
ok(){ echo -e "  ${GRN}✓${RST} $*"; }
info(){ echo -e "  ${CYN}i${RST} $*"; }
warn(){ echo -e "  ${YEL}!${RST} $*"; }
err(){ echo -e "  ${RED}✗${RST} $*"; }

echo -e "${BOLD}${CYN}apex-recon dependency installer${RST}\n"

# ---- Go -------------------------------------------------------------------- #
if ! command -v go >/dev/null 2>&1; then
  err "Go is not installed. Install Go 1.21+ first:"
  echo -e "     ${GRY}https://go.dev/doc/install   (or: sudo apt install golang-go)${RST}"
  GO_OK=0
else
  ok "Go $(go version | awk '{print $3}') found"
  GO_OK=1
  export PATH="$PATH:$(go env GOPATH)/bin"
fi

goinstall(){  # goinstall <name> <module@latest>
  local name="$1" mod="$2"
  if command -v "$name" >/dev/null 2>&1; then ok "$name already installed"; return; fi
  [ "$GO_OK" = 1 ] || { warn "skipping $name (no Go)"; return; }
  info "installing $name ..."
  if go install "$mod" >/tmp/apex_go_$name.log 2>&1; then ok "$name installed"
  else err "$name failed (see /tmp/apex_go_$name.log)"; fi
}

echo -e "\n${BOLD}Go tools${RST}"
goinstall subfinder   github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
goinstall assetfinder github.com/tomnomnom/assetfinder@latest
goinstall httpx       github.com/projectdiscovery/httpx/cmd/httpx@latest
goinstall dnsx        github.com/projectdiscovery/dnsx/cmd/dnsx@latest
goinstall gau         github.com/lc/gau/v2/cmd/gau@latest
goinstall waybackurls github.com/tomnomnom/waybackurls@latest
goinstall katana      github.com/projectdiscovery/katana/cmd/katana@latest
goinstall hakrawler   github.com/hakluke/hakrawler@latest
goinstall gospider    github.com/jaeles-project/gospider@latest
goinstall unfurl      github.com/tomnomnom/unfurl@latest
goinstall anew        github.com/tomnomnom/anew@latest
goinstall jsluice     github.com/BishopFox/jsluice/cmd/jsluice@latest
goinstall mantra      github.com/Brosck/mantra@latest
goinstall nuclei      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
goinstall ffuf        github.com/ffuf/ffuf/v2@latest

# ---- Python / pipx --------------------------------------------------------- #
echo -e "\n${BOLD}Python tools${RST}"
if ! command -v pipx >/dev/null 2>&1; then
  warn "pipx not found — installing via pip"
  python3 -m pip install --user pipx >/dev/null 2>&1 && python3 -m pipx ensurepath >/dev/null 2>&1
fi
pyinstall(){  # pyinstall <cmd> <pipx-pkg>
  local cmd="$1" pkg="$2"
  if command -v "$cmd" >/dev/null 2>&1; then ok "$cmd already installed"; return; fi
  if command -v pipx >/dev/null 2>&1; then
    info "installing $pkg ..."
    pipx install "$pkg" >/tmp/apex_py_$cmd.log 2>&1 && ok "$cmd installed" || err "$cmd failed (see /tmp/apex_py_$cmd.log)"
  else
    python3 -m pip install --user "$pkg" >/dev/null 2>&1 && ok "$cmd installed (pip)" || err "$cmd failed"
  fi
}
pyinstall waymore waymore
pyinstall uro uro
# js-beautify ships the `js-beautify` binary via the jsbeautifier package
if command -v js-beautify >/dev/null 2>&1; then ok "js-beautify already installed"; else
  python3 -m pip install --user jsbeautifier >/dev/null 2>&1 && ok "js-beautify installed" || warn "js-beautify failed (optional)"
fi

# ---- trufflehog (official installer) --------------------------------------- #
echo -e "\n${BOLD}trufflehog${RST}"
if command -v trufflehog >/dev/null 2>&1; then ok "trufflehog already installed"; else
  info "installing trufflehog ..."
  if curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
      | sh -s -- -b "$(go env GOPATH 2>/dev/null)/bin" >/tmp/apex_th.log 2>&1; then
    ok "trufflehog installed"
  else warn "trufflehog failed (optional; see /tmp/apex_th.log)"; fi
fi

# ---- SecLists (fuzz base wordlist) ----------------------------------------- #
echo -e "\n${BOLD}SecLists${RST}"
if [ -d "$HOME/SecLists" ] || [ -d /usr/share/seclists ]; then
  ok "SecLists already present"
else
  info "cloning SecLists (shallow) to ~/SecLists ..."
  git clone --depth 1 https://github.com/danielmiessler/SecLists "$HOME/SecLists" >/tmp/apex_seclists.log 2>&1 \
    && ok "SecLists cloned" || warn "SecLists clone failed (fuzzing still works with built-in list)"
fi

# ---- subfinder/PD note ----------------------------------------------------- #
echo -e "\n${BOLD}Done.${RST}"
echo -e "  ${GRY}Make sure \$(go env GOPATH)/bin is on your PATH:${RST}"
echo -e "    ${GRY}echo 'export PATH=\"\$PATH:\$(go env GOPATH)/bin\"' >> ~/.bashrc && source ~/.bashrc${RST}"
echo -e "  ${GRY}Then verify with:${RST}  python3 apex-recon.py --check"
echo -e "  ${GRY}For best passive results add API keys to ~/.config/subfinder/provider-config.yaml${RST}"
