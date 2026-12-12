#!/usr/bin/env bash
# ==============================================================================
#  BugTools v2.0.0 — Instalador & Gerenciador Completo de Bug Bounty
#  Ref: https://docs.projectdiscovery.io/opensource (PDTM) + Comunidade
#
#  Uso:
#    bugtools                        # Instala tudo (idempotente)
#    bugtools --check                # Audita o que falta
#    bugtools --verify               # Smoke-test real dos binários
#    bugtools --update               # Atualiza todas as tools
#    bugtools --category pd,vuln     # Instala categorias específicas
#    bugtools --jobs 4               # Paralelismo no go install
#    bugtools --configure-path       # Ajusta PATH no ~/.bashrc / ~/.zshrc
#    bugtools --dry-run              # Simula sem instalar
#    bugtools --list                 # Lista categorias e tools
# ==============================================================================
set -uo pipefail

# ==============================================================================
#  [01] CONFIGURAÇÃO & DETECÇÃO DE PLATAFORMA (Linux / macOS / WSL)
# ==============================================================================
TOOL_NAME="BugTools"
TOOL_VERSION="3.0.0"
REPO_RAW_URL="https://raw.githubusercontent.com/MateusVerass/BugTools/main/bugtools.sh"

resolve_path() {
    local target="$1"
    if command -v readlink >/dev/null 2>&1 && readlink -f "$target" >/dev/null 2>&1; then
        readlink -f "$target"
    elif command -v realpath >/dev/null 2>&1 && realpath "$target" >/dev/null 2>&1; then
        realpath "$target"
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$target"
    else
        (cd "$(dirname "$target")" && printf '%s/%s\n' "$(pwd)" "$(basename "$target")")
    fi
}

BUGTOOLS_HOME="${BUGTOOLS_HOME:-$HOME/.bugtools}"
LOG_DIR="$BUGTOOLS_HOME/logs"
LOG_FILE="$LOG_DIR/bugtools.log"
WORDLIST_DIR="$BUGTOOLS_HOME/wordlists"
GIT_TOOLS_DIR="$BUGTOOLS_HOME/tools"

_src="${BASH_SOURCE[0]:-}"
if [[ -n "$_src" && -f "$_src" ]]; then
    SCRIPT_PATH="$(resolve_path "$_src")"
else
    # Execução via pipe (ex: curl -fsSL ... | bash)
    SCRIPT_PATH="$BUGTOOLS_HOME/bugtools.sh"
fi
unset _src

# Detecta OS, arquitetura e gerenciador de pacotes
detect_platform() {
    local uname_s uname_m
    uname_s="$(uname -s 2>/dev/null || echo unknown)"
    uname_m="$(uname -m 2>/dev/null || echo unknown)"

    case "$uname_s" in
        Linux*)
            if grep -qiE "microsoft|wsl" /proc/version 2>/dev/null; then
                OS_TYPE="wsl"
            else
                OS_TYPE="linux"
            fi
            ;;
        Darwin*) OS_TYPE="macos" ;;
        *)       OS_TYPE="unknown" ;;
    esac

    case "$uname_m" in
        x86_64|amd64)  ARCH_TYPE="amd64" ;;
        aarch64|arm64) ARCH_TYPE="arm64" ;;
        *)             ARCH_TYPE="$uname_m" ;;
    esac

    if [[ "$OS_TYPE" == "macos" ]] && command -v brew >/dev/null 2>&1; then
        PKG_MGR="brew"
    elif command -v apt-get >/dev/null 2>&1; then
        PKG_MGR="apt"
    elif command -v pacman >/dev/null 2>&1; then
        PKG_MGR="pacman"
    elif command -v dnf >/dev/null 2>&1; then
        PKG_MGR="dnf"
    elif command -v yum >/dev/null 2>&1; then
        PKG_MGR="yum"
    elif command -v apk >/dev/null 2>&1; then
        PKG_MGR="apk"
    elif command -v zypper >/dev/null 2>&1; then
        PKG_MGR="zypper"
    elif command -v brew >/dev/null 2>&1; then
        PKG_MGR="brew"
    else
        PKG_MGR="none"
    fi
}
detect_platform

# Guarda PATH original do shell pai (para saber se precisa recarregar no fim)
ORIG_PATH="${PATH:-}"

# Prioridade correta no PATH: evita conflito /usr/bin/httpx (Python) vs PD httpx
# Inclui Go user-local (~/.local/go/bin) e Homebrew (/opt/homebrew/bin)
export PATH="$HOME/.pdtm/go/bin:$HOME/go/bin:$HOME/.local/go/bin:$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export GOPATH="${GOPATH:-$HOME/go}"
export GOBIN="${GOBIN:-$GOPATH/bin}"

# Evita rate limit 403 do GitHub API no pdtm reaproveitando token do gh CLI (nunca logado)
if [[ -z "${GITHUB_TOKEN:-}" ]] && command -v gh >/dev/null 2>&1; then
    _gh_tok="$(gh auth token 2>/dev/null || true)"
    [[ -n "$_gh_tok" ]] && export GITHUB_TOKEN="$_gh_tok"
    unset _gh_tok
fi

# Cleanup seguro em caso de interrupção (Ctrl+C)
TMP_PATHS=()
cleanup() {
    local p
    for p in "${TMP_PATHS[@]:-}"; do
        [[ -n "$p" && -e "$p" ]] && rm -rf "$p"
    done
}
trap cleanup EXIT INT TERM

# Defaults
MODE="install"          # install | check | verify | doctor | self-update | keys | init-keys | update | list
PROFILE="full"          # full (padrão: instala tudo) | minimal | web | api | cloud
CATEGORIES="all"
JOBS=4
DRY_RUN=false
CONFIGURE_PATH=true
RELOAD_SHELL=false
INSTALL_SYS_DEPS=true
AUTO_BOOTSTRAP=true
SHOW_BANNER=true

# Contadores globais
CNT_INSTALLED=0
CNT_SKIPPED=0
CNT_FAILED=0
FAILED_TOOLS=()

# Cores
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BLUE='\033[0;34m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
RESET='\033[0m'

# ==============================================================================
#  [02] CATÁLOGO DE FERRAMENTAS
# ==============================================================================

# 1. ProjectDiscovery Open Source (gerenciadas via PDTM, com fallback go install)
#    Ref: https://docs.projectdiscovery.io/opensource
PD_CORE_TOOLS=(
    "subfinder:github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "httpx:github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "nuclei:github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "naabu:github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "katana:github.com/projectdiscovery/katana/cmd/katana@latest"
    "dnsx:github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "tlsx:github.com/projectdiscovery/tlsx/cmd/tlsx@latest"
    "alterx:github.com/projectdiscovery/alterx/cmd/alterx@latest"
    "shuffledns:github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest"
    "asnmap:github.com/projectdiscovery/asnmap/cmd/asnmap@latest"
    "mapcidr:github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest"
    "cdncheck:github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest"
    "cloudlist:github.com/projectdiscovery/cloudlist/cmd/cloudlist@latest"
    "uncover:github.com/projectdiscovery/uncover/cmd/uncover@latest"
    "urlfinder:github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest"
    "interactsh-client:github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
    "cvemap:github.com/projectdiscovery/cvemap/cmd/cvemap@latest"
    "notify:github.com/projectdiscovery/notify/cmd/notify@latest"
    "proxify:github.com/projectdiscovery/proxify/cmd/proxify@latest"
    "chaos:github.com/projectdiscovery/chaos-client/cmd/chaos@latest"
    "tldfinder:github.com/projectdiscovery/tldfinder/cmd/tldfinder@latest"
)

# 2. Recon, Subdomínios, Cloud & Screenshots (Go)
GO_RECON_TOOLS=(
    "amass:github.com/owasp-amass/amass/v4/...@latest"
    "assetfinder:github.com/tomnomnom/assetfinder@latest"
    "puredns:github.com/d3mondev/puredns/v2@latest"
    "github-subdomains:github.com/gwen001/github-subdomains@latest"
    "hakrevdns:github.com/hakluke/hakrevdns@latest"
    "haktrails:github.com/hakluke/haktrails@latest"
    "cero:github.com/glebarez/cero@latest"
    "metabigor:github.com/j3ssie/metabigor@latest"
    "s3scanner:github.com/sa7mon/s3scanner@latest"
    "gowitness:github.com/sensepost/gowitness@latest"
    "smap:github.com/s0md3v/smap/cmd/smap@latest"
)

# 3. Crawling, URLs & Archive Mining (Go)
GO_CRAWL_TOOLS=(
    "gau:github.com/lc/gau/v2/cmd/gau@latest"
    "waybackurls:github.com/tomnomnom/waybackurls@latest"
    "gospider:github.com/jaeles-project/gospider@latest"
    "hakrawler:github.com/hakluke/hakrawler@latest"
    "cariddi:github.com/edoardottt/cariddi/cmd/cariddi@latest"
)

# 4. Fuzzing, Content Discovery, API & 403/IIS Bypass (Go)
GO_FUZZ_TOOLS=(
    "ffuf:github.com/ffuf/ffuf/v2@latest"
    "gobuster:github.com/OJ/gobuster/v3@latest"
    "nomore403:github.com/devploit/nomore403@latest"
    "shortscan:github.com/bitquark/shortscan/cmd/shortscan@latest"
    "kiterunner:github.com/assetnote/kiterunner/cmd/kiterunner@latest"
)

# 5. Vulnerability Scanning — XSS, CRLF, Cache Poisoning, BLH, Takeover (Go)
GO_VULN_TOOLS=(
    "dalfox:github.com/hahwul/dalfox/v2@latest"
    "kxss:github.com/Emoe/kxss@latest"
    "Gxss:github.com/KathanP19/Gxss@latest"
    "airixss:github.com/ferreiraklet/airixss@latest"
    "crlfuzz:github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest"
    "subzy:github.com/PentestPad/subzy@latest"
    "subjack:github.com/haccer/subjack@latest"
    "jaeles:github.com/jaeles-project/jaeles@latest"
    "Web-Cache-Vulnerability-Scanner:github.com/Hackmanit/Web-Cache-Vulnerability-Scanner@latest"
    "socialhunter:github.com/utkusen/socialhunter@latest"
)

# 6. JavaScript Analysis & Secrets (Go)
GO_JS_TOOLS=(
    "jsluice:github.com/BishopFox/jsluice/cmd/jsluice@latest"
    "subjs:github.com/lc/subjs@latest"
    "getJS:github.com/003random/getJS/v2@latest"
    "mantra:github.com/brosck/mantra@latest"
    "gitleaks:github.com/zricethezav/gitleaks/v8@latest"
    "git-hound:github.com/tillson/git-hound@latest"
)

# 7. Pipeline & TomNomNom Utilities (Go)
GO_UTILS_TOOLS=(
    "anew:github.com/tomnomnom/anew@latest"
    "unfurl:github.com/tomnomnom/unfurl@latest"
    "qsreplace:github.com/tomnomnom/qsreplace@latest"
    "gf:github.com/tomnomnom/gf@latest"
    "httprobe:github.com/tomnomnom/httprobe@latest"
    "meg:github.com/tomnomnom/meg@latest"
    "gron:github.com/tomnomnom/gron@latest"
    "fff:github.com/tomnomnom/fff@latest"
    "rush:github.com/shenwei356/rush@latest"
)

# 8. Python Tools (via pipx — isoladas, sem sujar Python do sistema)
PIPX_TOOLS=(
    "bbot:bbot"
    "waymore:git+https://github.com/xnl-h4ck3r/waymore.git"
    "wafw00f:wafw00f"
    "arjun:arjun"
    "uro:uro"
    "dirsearch:dirsearch"
    "xnLinkFinder:xnLinkFinder"
    "inql:inql"
    "clairvoyance:clairvoyance"
    "commix:commix"
    "ghauri:git+https://github.com/r0oth3x49/ghauri.git"
    "paramspider:git+https://github.com/devanshbatham/ParamSpider.git"
    "dnsgen:dnsgen"
    "certstream:certstream"
    "shodan:shodan"
    "bbrf:bbrf"
    "git-dumper:git-dumper"
)

# 9. Rust / Precompiled Binaries (auto-detecta OS/Arch com fallback cargo)
RUST_TOOLS=(
    "feroxbuster:feroxbuster"
    "x8:x8-auto"
    "findomain:findomain-auto"
    "rustscan:rustscan"
)

# 10. Git CLI Tools (clonadas em $BASE/tools/arsenal/bugbounty/ + wrappers em ~/.local/bin)
# Formato: nome|repo_url|entrypoint_relativo|wrapper_cmd (vazio = só referência)
GIT_TOOLS=(
    "Corsy|https://github.com/s0md3v/Corsy.git|corsy.py|corsy"
    "smuggler|https://github.com/defparam/smuggler.git|smuggler.py|smuggler"
    "jwt_tool|https://github.com/ticarpi/jwt_tool.git|jwt_tool.py|jwt-tool"
    "cloud_enum|https://github.com/initstring/cloud_enum.git|cloud_enum.py|cloud-enum"
    "SecretFinder|https://github.com/m4ll0k/SecretFinder.git|SecretFinder.py|secretfinder"
    "SSRFmap|https://github.com/swisskyrepo/SSRFmap.git|ssrfmap.py|ssrfmap"
    "SSTImap|https://github.com/vladko312/SSTImap.git|sstimap.py|sstimap"
    "XSStrike|https://github.com/s0md3v/XSStrike.git|xsstrike.py|xsstrike"
    "LinkFinder|https://github.com/GerbenJavado/LinkFinder.git|linkfinder.py|linkfinder"
    "graphql-cop|https://github.com/dolevf/graphql-cop.git|graphql-cop.py|graphql-cop"
    "KingOfBugBountyTips|https://github.com/KingOfBugbounty/KingOfBugBountyTips.git||"
)

# 11. Dependências de Sistema (mapeadas por gerenciador: apt/pacman/dnf/apk/zypper/brew)
SYS_DEPS_KEYS=(
    "libpcap"
    "massdns"
    "masscan"
    "prips"
    "parallel"
    "jq"
    "git"
    "curl"
    "wget"
    "unzip"
    "nmap"
    "sqlmap"
)

# ==============================================================================
#  [03] UI, BANNER & HELPERS
# ==============================================================================
show_banner() {
    [[ "$SHOW_BANNER" != true ]] && return 0
    echo -e "${DIM}${BLUE}  ┌─────────────────────────────────────────────────────────────────────────┐${RESET}"
    echo -e "${BOLD}${CYAN}  │  ██████╗ ██╗   ██╗ ██████╗ ████████╗ ██████╗  ██████╗ ██╗     ███████╗  │${RESET}"
    echo -e "${BOLD}${CYAN}  │  ██╔══██╗██║   ██║██╔════╝ ╚══██╔══╝██╔═══██╗██╔═══██╗██║     ██╔════╝  │${RESET}"
    echo -e "${BOLD}${BLUE}  │  ██████╔╝██║   ██║██║  ███╗   ██║   ██║   ██║██║   ██║██║     ███████╗  │${RESET}"
    echo -e "${BOLD}${BLUE}  │  ██╔══██╗██║   ██║██║   ██║   ██║   ██║   ██║██║   ██║██║     ╚════██║  │${RESET}"
    echo -e "${BOLD}${MAGENTA}  │  ██████╔╝╚██████╔╝╚██████╔╝   ██║   ╚██████╔╝╚██████╔╝███████╗███████║  │${RESET}"
    echo -e "${BOLD}${MAGENTA}  │  ╚═════╝  ╚═════╝  ╚═════╝    ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝╚══════╝  │${RESET}"
    echo -e "${DIM}${BLUE}  ├─────────────────────────────────────────────────────────────────────────┤${RESET}"
    echo -e "  ${DIM}${BLUE}│${RESET}  ${BOLD}${MAGENTA}${TOOL_NAME} v${TOOL_VERSION}${RESET} ${DIM}— Cross-Platform Bug Bounty Toolchain Manager${RESET}          ${DIM}${BLUE}│${RESET}"
    echo -e "  ${DIM}${BLUE}│${RESET}  ${DIM}github.com/MateusVerass/BugTools  •  docs.projectdiscovery.io${RESET}          ${DIM}${BLUE}│${RESET}"
    echo -e "${DIM}${BLUE}  └─────────────────────────────────────────────────────────────────────────┘${RESET}\n"
}

log_msg() {
    mkdir -p "$LOG_DIR"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

ok()     { echo -e "  ${GREEN}✓${RESET} $*"; log_msg "OK: $*"; }
warn()   { echo -e "  ${YELLOW}⚠${RESET} $*"; log_msg "WARN: $*"; }
fail()   { echo -e "  ${RED}✗${RESET} $*"; log_msg "FAIL: $*"; }
info()   { echo -e "  ${CYAN}⚙${RESET} $*"; }
header() { echo -e "\n${BOLD}${BLUE}═══ $* ═══${RESET}"; }

usage() {
    show_banner
    printf '%b\n' "${BOLD}USO:${RESET}
  bugtools [OPÇÕES]
  $0 [OPÇÕES]

${BOLD}OPÇÕES:${RESET}
  --check                  Apenas verifica o que está instalado vs faltando
  --verify                 Executa smoke-test real (--version/--help) nos binários
  --doctor                 Diagnóstico completo do ambiente (Go, httpx, ulimit, disco, DNS)
  --self-update            Atualiza o próprio BugTools direto da última versão no GitHub
  --keys                   Audita arquivos de API Keys (subfinder, uncover, shodan, etc.)
  --init-keys              Cria templates vazios (chmod 600) para API Keys ausentes
  --update                 Atualiza PDTM, Nuclei templates, Go/pipx tools e wordlists
  --profile <perfil>       Perfil pronto de instalação (padrão: full = instala tudo)
                           Opções: full, minimal, web, api, cloud
  --category <lista>       Categorias separadas por vírgula (sobrescreve --profile)
                           Opções: all, bootstrap, deps, pd, recon, crawl, fuzz,
                                   vuln, js, utils, python, rust, git, gf, wordlists
  --jobs <N>               Número de instalações Go em paralelo (padrão: 4)
  --no-sys-deps, --no-apt  Pula instalação de pacotes de sistema (apt/brew/pacman/dnf)
  --no-bootstrap           Não instala runtimes automaticamente (Go, Python/pipx, Rust)
  --configure-path         Configura PATH no shell rc (já ativo por padrão no install)
  --no-path                Não altera arquivos rc do shell (~/.bashrc, ~/.zshrc, etc.)
  --reload                 Recarrega o shell automaticamente ao final (exec \$SHELL -l)
  --dry-run                Mostra o que seria executado sem alterar o sistema
  --no-banner              Oculta o banner ASCII
  --list                   Lista todas as categorias e ferramentas
  -v, --version            Exibe a versão do ${TOOL_NAME}
  -h, --help               Exibe esta ajuda

${BOLD}EXEMPLOS:${RESET}
  bugtools --check
  bugtools --verify
  bugtools --doctor
  bugtools --profile web
  bugtools --category pd,recon,vuln
  bugtools --update
  bugtools --self-update"
}

has_category() {
    local target="$1"
    [[ "$CATEGORIES" == "all" ]] && return 0
    [[ ",$CATEGORIES," == *",$target,"* ]] && return 0
    return 1
}

is_pd_httpx() {
    local bin_path out
    bin_path="$(command -v httpx 2>/dev/null || true)"
    [[ -z "$bin_path" ]] && return 1
    out="$("$bin_path" -version 2>&1 || true)"
    [[ "$out" == *"projectdiscovery.io"* ]]
}

tool_installed() {
    local name="$1"
    if [[ "$name" == "httpx" ]]; then
        is_pd_httpx
        return $?
    fi
    command -v "$name" >/dev/null 2>&1
}

to_lower() {
    printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

run_with_timeout() {
    local secs="$1"; shift
    if command -v timeout >/dev/null 2>&1; then
        timeout "$secs" "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "$secs" "$@"
    else
        "$@"
    fi
}

map_sys_pkg() {
    local key="$1"
    case "$PKG_MGR:$key" in
        apt:libpcap)            echo "libpcap-dev" ;;
        dnf:libpcap|yum:libpcap|zypper:libpcap) echo "libpcap-devel" ;;
        apk:libpcap)            echo "libpcap-dev" ;;
        pacman:libpcap|brew:libpcap) echo "libpcap" ;;
        # Alguns pacotes não existem nos repos padrão de todas as distros
        brew:prips|dnf:prips|yum:prips|apk:prips|zypper:prips) echo "" ;;
        dnf:massdns|yum:massdns|apk:massdns|zypper:massdns)    echo "" ;;
        *)                      echo "$key" ;;
    esac
}

sys_pkg_installed() {
    local key="$1" pkg="$2"
    case "$PKG_MGR" in
        apt)    dpkg -s "$pkg" >/dev/null 2>&1 && return 0 ;;
        pacman) pacman -Qi "$pkg" >/dev/null 2>&1 && return 0 ;;
        dnf|yum|zypper) rpm -q "$pkg" >/dev/null 2>&1 && return 0 ;;
        apk)    apk info -e "$pkg" >/dev/null 2>&1 && return 0 ;;
        brew)   brew list --formula "$pkg" >/dev/null 2>&1 && return 0 ;;
    esac
    # Fallback por binário (exceto libs como libpcap)
    [[ "$key" != "libpcap" ]] && command -v "$key" >/dev/null 2>&1
}

# ==============================================================================
#  [04] BOOTSTRAP DE RUNTIMES (Go, Python/pipx, Rust, Build Tools)
# ==============================================================================

go_version_ok() {
    command -v go >/dev/null 2>&1 || return 1
    local ver major minor
    ver="$(go version 2>/dev/null | sed -n 's/.*go\([0-9]*\)\.\([0-9]*\).*/\1.\2/p')"
    [[ -z "$ver" ]] && return 1
    major="${ver%%.*}"
    minor="${ver#*.}"
    [[ "$major" -gt 1 ]] || { [[ "$major" -eq 1 && "$minor" -ge 22 ]]; }
}

run_pkg_install() {
    local pkgs=("$@")
    [[ ${#pkgs[@]} -eq 0 ]] && return 0
    local cmd=""
    case "$PKG_MGR" in
        apt)    cmd="sudo apt-get update -qq && sudo apt-get install -y -qq ${pkgs[*]}" ;;
        pacman) cmd="sudo pacman -Sy --noconfirm --needed ${pkgs[*]}" ;;
        dnf)    cmd="sudo dnf install -y -q ${pkgs[*]}" ;;
        yum)    cmd="sudo yum install -y -q ${pkgs[*]}" ;;
        apk)    cmd="sudo apk add --no-cache ${pkgs[*]}" ;;
        zypper) cmd="sudo zypper --non-interactive install ${pkgs[*]}" ;;
        brew)   cmd="brew install ${pkgs[*]}" ;;
        *)      return 1 ;;
    esac

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] $cmd"
        return 0
    fi

    if [[ "$PKG_MGR" == "brew" ]]; then
        brew install "${pkgs[@]}" >> "$LOG_FILE" 2>&1
    elif [[ $EUID -eq 0 ]]; then
        bash -c "${cmd//sudo /}" >> "$LOG_FILE" 2>&1
    elif sudo -n true 2>/dev/null; then
        bash -c "$cmd" >> "$LOG_FILE" 2>&1
    else
        warn "Sem sudo sem senha. Rode manualmente: $cmd"
        return 2
    fi
}

install_go_runtime() {
    if go_version_ok; then
        ok "Go ($(go version | awk '{print $3}'))"
        return 0
    fi

    if [[ "$MODE" == "check" ]]; then
        fail "Go (>= 1.22 necessário; atual: $(go version 2>/dev/null || echo 'não instalado'))"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("runtime:go")
        return 0
    fi

    if [[ "$OS_TYPE" == "macos" && "$PKG_MGR" == "brew" ]]; then
        info "Instalando Go via Homebrew..."
        run_pkg_install go && ok "Go instalado ($(go version 2>/dev/null || echo ok))" || fail "Falha ao instalar Go via brew"
        return 0
    fi

    # Linux/WSL: instala tarball oficial user-local em ~/.local/go (não precisa sudo e garante versão >= 1.22)
    local go_arch="$ARCH_TYPE"
    [[ "$go_arch" == "amd64" || "$go_arch" == "arm64" ]] || { warn "Arquitetura $go_arch não suportada para tarball Go automático"; return 1; }

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] Baixar Go latest de https://go.dev/VERSION?m=text -> $HOME/.local/go"
        return 0
    fi

    local latest_go
    latest_go="$(curl -fsSL "https://go.dev/VERSION?m=text" 2>/dev/null | head -n 1 | tr -d '\r\n')"
    if [[ -z "$latest_go" ]]; then
        fail "Não foi possível consultar versão mais recente do Go em go.dev"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("runtime:go")
        return 1
    fi

    local url="https://go.dev/dl/${latest_go}.linux-${go_arch}.tar.gz"
    local tmp_tar
    tmp_tar="$(mktemp)"
    TMP_PATHS+=("$tmp_tar")

    info "Instalando ${latest_go} (linux/${go_arch}) em $HOME/.local/go..."
    if curl -fsSL "$url" -o "$tmp_tar" 2>> "$LOG_FILE"; then
        rm -rf "$HOME/.local/go"
        mkdir -p "$HOME/.local"
        tar -C "$HOME/.local" -xzf "$tmp_tar" 2>> "$LOG_FILE"
        export PATH="$HOME/.local/go/bin:$PATH"
        ok "Go instalado: $(go version 2>/dev/null || echo "$latest_go")"
        CNT_INSTALLED=$((CNT_INSTALLED + 1))
    else
        fail "Falha ao baixar $url"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("runtime:go")
    fi
    rm -f "$tmp_tar"
}

install_python_runtime() {
    local has_py=false has_pipx=false
    command -v python3 >/dev/null 2>&1 && has_py=true
    command -v pipx >/dev/null 2>&1 && has_pipx=true

    if [[ "$has_py" == true && "$has_pipx" == true ]]; then
        ok "Python3 ($(python3 --version 2>&1)) + pipx ($(pipx --version 2>&1))"
        return 0
    fi

    if [[ "$MODE" == "check" ]]; then
        [[ "$has_py" == true ]] && ok "Python3 ($(python3 --version 2>&1))" || { fail "python3 (faltando)"; CNT_FAILED=$((CNT_FAILED + 1)); FAILED_TOOLS+=("runtime:python3"); }
        [[ "$has_pipx" == true ]] && ok "pipx ($(pipx --version 2>&1))" || { fail "pipx (faltando)"; CNT_FAILED=$((CNT_FAILED + 1)); FAILED_TOOLS+=("runtime:pipx"); }
        return 0
    fi

    if [[ "$INSTALL_SYS_DEPS" == true && "$PKG_MGR" != "none" ]]; then
        local py_pkgs=()
        case "$PKG_MGR" in
            apt)    py_pkgs=(python3 python3-pip python3-venv pipx) ;;
            pacman) py_pkgs=(python python-pip python-pipx) ;;
            dnf|yum) py_pkgs=(python3 python3-pip pipx) ;;
            apk)    py_pkgs=(python3 py3-pip) ;;
            zypper) py_pkgs=(python3 python3-pip python3-pipx) ;;
            brew)   py_pkgs=(python pipx) ;;
        esac
        info "Garantindo Python3 / venv / pipx via $PKG_MGR..."
        run_pkg_install "${py_pkgs[@]}" || true
    fi

    # Fallback: instala pipx user-local via pip se o gerenciador não instalou
    if ! command -v pipx >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        if [[ "$DRY_RUN" == true ]]; then
            info "[DRY-RUN] python3 -m pip install --user pipx"
        else
            info "Instalando pipx via pip (--user)..."
            python3 -m pip install --user --break-system-packages pipx >> "$LOG_FILE" 2>&1 \
                || python3 -m pip install --user pipx >> "$LOG_FILE" 2>&1 \
                || warn "Não foi possível instalar pipx automaticamente"
        fi
    fi

    if command -v pipx >/dev/null 2>&1; then
        ok "Python3 + pipx prontos"
    else
        warn "pipx ainda indisponível — tools da categoria 'python' serão puladas"
    fi
}

install_rust_runtime() {
    if command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1; then
        ok "Rust/Cargo ($(cargo --version 2>&1))"
        return 0
    fi

    if [[ "$MODE" == "check" ]]; then
        fail "Rust/Cargo (faltando)"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("runtime:rust")
        return 0
    fi

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path"
        return 0
    fi

    info "Instalando Rust/Cargo via rustup oficial (~/.cargo/bin)..."
    if curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path >> "$LOG_FILE" 2>&1; then
        export PATH="$HOME/.cargo/bin:$PATH"
        ok "Rust/Cargo instalado: $(cargo --version 2>&1)"
        CNT_INSTALLED=$((CNT_INSTALLED + 1))
    else
        fail "Falha ao instalar Rust via rustup (veja $LOG_FILE)"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("runtime:rust")
    fi
}

bootstrap_runtimes() {
    header "Bootstrap de Runtimes (Go, Python/pipx, Rust, Build Tools)"

    # 1. Base CLI + Compilador C (necessário para CGO como naabu/pcap e crates Rust)
    local base_missing=()
    for cmd in git curl unzip gcc; do
        command -v "$cmd" >/dev/null 2>&1 || base_missing+=("$cmd")
    done
    if [[ ${#base_missing[@]} -eq 0 ]]; then
        ok "Base CLI & compilador C (git, curl, unzip, gcc)"
    elif [[ "$MODE" == "check" ]]; then
        fail "Base CLI faltando: ${base_missing[*]}"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("runtime:base(${base_missing[*]})")
    elif [[ "$INSTALL_SYS_DEPS" == true && "$PKG_MGR" != "none" ]]; then
        local base_pkgs=()
        case "$PKG_MGR" in
            apt)    base_pkgs=(git curl wget unzip tar build-essential pkg-config libpcap-dev) ;;
            pacman) base_pkgs=(git curl wget unzip tar base-devel pkgconf libpcap) ;;
            dnf|yum) base_pkgs=(git curl wget unzip tar gcc gcc-c++ make pkgconfig libpcap-devel) ;;
            apk)    base_pkgs=(git curl wget unzip tar build-base pkgconfig libpcap-dev) ;;
            zypper) base_pkgs=(git curl wget unzip tar gcc make pkg-config libpcap-devel) ;;
            brew)   base_pkgs=(git curl wget unzip libpcap) ;;
        esac
        info "Instalando base CLI e compiladores via $PKG_MGR..."
        run_pkg_install "${base_pkgs[@]}" || true
    fi

    # 2. Runtimes das linguagens
    install_go_runtime
    install_python_runtime
    install_rust_runtime
}

check_prereqs() {
    mkdir -p "$GOBIN" "$HOME/.pdtm/go/bin" "$HOME/.local/go/bin" "$HOME/.local/bin" "$HOME/.cargo/bin" "$WORDLIST_DIR"

    # Se AUTO_BOOTSTRAP ativo e não for --check, já garante Go/Python/Rust automaticamente
    if [[ "$MODE" != "check" && "$AUTO_BOOTSTRAP" == true ]] && ! has_category "bootstrap"; then
        if ! go_version_ok || ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
            bootstrap_runtimes
        fi
    fi

    local missing=()
    for cmd in go git curl; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        fail "Pré-requisitos ausentes: ${missing[*]}"
        echo "  Rode 'bugtools --category bootstrap' para instalar Go, Python/pipx e Rust automaticamente."
        exit 1
    fi
}

# ==============================================================================
#  [05] INSTALADORES POR CATEGORIA
# ==============================================================================

install_massdns_fallback() {
    if command -v massdns >/dev/null 2>&1; then
        ok "massdns ($(command -v massdns))"
        return 0
    fi
    if [[ "$MODE" == "check" ]]; then
        return 0
    fi
    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] Compilar blechschmidt/massdns -> $HOME/.local/bin/massdns"
        return 0
    fi
    if ! command -v make >/dev/null 2>&1 || ! command -v gcc >/dev/null 2>&1; then
        warn "massdns: make/gcc indisponíveis para build user-local"
        return 0
    fi

    local tmp_md
    tmp_md="$(mktemp -d)"
    TMP_PATHS+=("$tmp_md")
    info "Compilando massdns (user-local, sem sudo) -> ~/.local/bin/massdns..."
    if git clone --depth 1 https://github.com/blechschmidt/massdns.git "$tmp_md/massdns" >> "$LOG_FILE" 2>&1 \
        && make -C "$tmp_md/massdns" >> "$LOG_FILE" 2>&1 \
        && [[ -x "$tmp_md/massdns/bin/massdns" ]]; then
        mkdir -p "$HOME/.local/bin"
        cp -f "$tmp_md/massdns/bin/massdns" "$HOME/.local/bin/massdns"
        chmod +x "$HOME/.local/bin/massdns"
        ok "massdns compilado e instalado em $HOME/.local/bin/massdns"
        CNT_INSTALLED=$((CNT_INSTALLED + 1))
    else
        warn "massdns: falha na compilação user-local (veja $LOG_FILE)"
    fi
    rm -rf "$tmp_md"
}

install_system_deps() {
    header "Dependências de Sistema ($OS_TYPE/$ARCH_TYPE via $PKG_MGR)"
    if [[ "$INSTALL_SYS_DEPS" != true ]]; then
        info "Pulando dependências de sistema (--no-sys-deps)"
        return 0
    fi
    if [[ "$PKG_MGR" == "none" ]]; then
        warn "Nenhum gerenciador de pacotes suportado detectado (apt/pacman/dnf/yum/apk/zypper/brew). Pulando."
        return 0
    fi

    local missing=()
    for key in "${SYS_DEPS_KEYS[@]}"; do
        local pkg
        pkg="$(map_sys_pkg "$key")"
        [[ -z "$pkg" ]] && continue
        if sys_pkg_installed "$key" "$pkg"; then
            ok "$PKG_MGR/$pkg (instalado)"
        else
            missing+=("$pkg")
            if [[ "$MODE" == "check" ]]; then
                fail "$PKG_MGR/$pkg (faltando)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$PKG_MGR:$pkg")
            fi
        fi
    done

    if [[ "$MODE" == "check" ]] || [[ ${#missing[@]} -eq 0 ]]; then
        return 0
    fi

    local install_cmd=""
    case "$PKG_MGR" in
        apt)    install_cmd="sudo apt-get update -qq && sudo apt-get install -y -qq ${missing[*]}" ;;
        pacman) install_cmd="sudo pacman -Sy --noconfirm --needed ${missing[*]}" ;;
        dnf)    install_cmd="sudo dnf install -y -q ${missing[*]}" ;;
        yum)    install_cmd="sudo yum install -y -q ${missing[*]}" ;;
        apk)    install_cmd="sudo apk add --no-cache ${missing[*]}" ;;
        zypper) install_cmd="sudo zypper --non-interactive install ${missing[*]}" ;;
        brew)   install_cmd="brew install ${missing[*]}" ;;
    esac

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] $install_cmd"
        return 0
    fi

    info "Instalando via $PKG_MGR: ${missing[*]}..."
    if [[ "$PKG_MGR" == "brew" ]]; then
        brew install "${missing[@]}" >> "$LOG_FILE" 2>&1 \
            && ok "Pacotes brew instalados: ${missing[*]}" \
            || warn "Alguns pacotes brew falharam (veja $LOG_FILE)"
    elif [[ $EUID -eq 0 ]]; then
        bash -c "${install_cmd//sudo /}" >> "$LOG_FILE" 2>&1 \
            && ok "Pacotes $PKG_MGR instalados: ${missing[*]}" \
            || warn "Alguns pacotes $PKG_MGR falharam (veja $LOG_FILE)"
    elif sudo -n true 2>/dev/null; then
        bash -c "$install_cmd" >> "$LOG_FILE" 2>&1 \
            && ok "Pacotes $PKG_MGR instalados: ${missing[*]}" \
            || warn "Alguns pacotes $PKG_MGR falharam (veja $LOG_FILE)"
    else
        warn "Sem sudo sem senha. Rode manualmente: $install_cmd"
    fi

    # Garante massdns user-local (usado por puredns/shuffledns) mesmo sem sudo ou em distros sem pacote
    install_massdns_fallback
}

install_pd_suite() {
    header "ProjectDiscovery Open Source Suite (PDTM)"

    if [[ "$MODE" == "check" ]]; then
        if command -v pdtm >/dev/null 2>&1; then
            ok "pdtm ($(command -v pdtm))"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
        else
            fail "pdtm (faltando)"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("pdtm")
        fi

        for entry in "${PD_CORE_TOOLS[@]}"; do
            local name="${entry%%:*}"
            if tool_installed "$name"; then
                ok "$name ($(command -v "$name"))"
                CNT_SKIPPED=$((CNT_SKIPPED + 1))
            else
                fail "$name (faltando)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$name")
            fi
        done
        return 0
    fi

    # 1. Instalar/Atualizar PDTM
    if ! command -v pdtm >/dev/null 2>&1 || [[ "$MODE" == "update" ]]; then
        if [[ "$DRY_RUN" == true ]]; then
            info "[DRY-RUN] go install -v github.com/projectdiscovery/pdtm/cmd/pdtm@latest"
        else
            info "Instalando/atualizando pdtm..."
            if go install -v github.com/projectdiscovery/pdtm/cmd/pdtm@latest >> "$LOG_FILE" 2>&1; then
                ok "pdtm instalado em $(command -v pdtm)"
                CNT_INSTALLED=$((CNT_INSTALLED + 1))
            else
                fail "Falha ao instalar pdtm (usando fallback go install)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("pdtm")
            fi
        fi
    else
        ok "pdtm já instalado"
    fi

    # 2. Executar pdtm -install-all / -update-all
    if command -v pdtm >/dev/null 2>&1; then
        if [[ "$DRY_RUN" == true ]]; then
            [[ "$MODE" == "update" ]] \
                && info "[DRY-RUN] pdtm -update-all" \
                || info "[DRY-RUN] pdtm -install-all"
        else
            if [[ "$MODE" == "update" ]]; then
                info "Executando pdtm -update-all..."
                pdtm -update-all >> "$LOG_FILE" 2>&1 && ok "pdtm -update-all concluído" || warn "pdtm -update-all teve avisos (veja $LOG_FILE)"
            else
                info "Executando pdtm -install-all (baixando binários oficiais ProjectDiscovery)..."
                pdtm -install-all >> "$LOG_FILE" 2>&1 && ok "pdtm -install-all concluído" || warn "pdtm -install-all teve avisos (veja $LOG_FILE)"
            fi
        fi
    fi

    # 3. Verificação + fallback go install para tools PD que ainda faltarem
    local fallback_list=()
    for entry in "${PD_CORE_TOOLS[@]}"; do
        local name="${entry%%:*}"
        if ! tool_installed "$name"; then
            fallback_list+=("$entry")
        else
            ok "$name ($(command -v "$name"))"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
        fi
    done

    if [[ ${#fallback_list[@]} -gt 0 ]]; then
        info "Fallback go install para ${#fallback_list[@]} tools PD ausentes..."
        install_go_batch "${fallback_list[@]}"
    fi

    # 4. Atualizar templates do Nuclei
    if command -v nuclei >/dev/null 2>&1; then
        if [[ "$DRY_RUN" == true ]]; then
            info "[DRY-RUN] nuclei -update-templates -silent"
        else
            info "Atualizando nuclei-templates..."
            nuclei -update-templates -silent >> "$LOG_FILE" 2>&1 \
                && ok "nuclei-templates atualizados" \
                || warn "Não foi possível atualizar nuclei-templates agora"
        fi
    fi
}

install_single_go_tool() {
    local entry="$1"
    local name="${entry%%:*}"
    local pkg="${entry#*:}"

    if [[ "$MODE" == "check" ]]; then
        if tool_installed "$name"; then
            ok "$name ($(command -v "$name"))"
            return 0
        else
            fail "$name (faltando)"
            return 2
        fi
    fi

    if [[ "$MODE" != "update" ]] && tool_installed "$name"; then
        ok "$name (já instalado)"
        return 3
    fi

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] go install -v $pkg"
        return 0
    fi

    if go install -v "$pkg" >> "$LOG_FILE" 2>&1; then
        ok "$name (instalado/atualizado)"
        return 0
    else
        fail "$name (erro em go install $pkg)"
        return 1
    fi
}

install_go_batch() {
    local entries=("$@")

    if [[ "$MODE" == "check" ]] || [[ "$DRY_RUN" == true ]] || [[ "$JOBS" -le 1 ]]; then
        for entry in "${entries[@]}"; do
            local name="${entry%%:*}"
            install_single_go_tool "$entry"
            local rc=$?
            case $rc in
                0) [[ "$MODE" == "check" ]] && CNT_SKIPPED=$((CNT_SKIPPED + 1)) || CNT_INSTALLED=$((CNT_INSTALLED + 1)) ;;
                3) CNT_SKIPPED=$((CNT_SKIPPED + 1)) ;;
                *) CNT_FAILED=$((CNT_FAILED + 1)); FAILED_TOOLS+=("$name") ;;
            esac
        done
        return 0
    fi

    # Execução paralela controlada por $JOBS
    local tmpdir
    tmpdir="$(mktemp -d)"
    TMP_PATHS+=("$tmpdir")
    local pids=()
    local names=()
    local running=0

    for entry in "${entries[@]}"; do
        local name="${entry%%:*}"
        if [[ "$MODE" != "update" ]] && tool_installed "$name"; then
            ok "$name (já instalado)"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
            continue
        fi

        (
            if go install -v "${entry#*:}" >> "$LOG_FILE" 2>&1; then
                echo "OK" > "$tmpdir/$name.status"
            else
                echo "FAIL" > "$tmpdir/$name.status"
            fi
        ) &
        pids+=($!)
        names+=("$name")
        running=$((running + 1))

        if [[ $running -ge $JOBS ]]; then
            wait -n 2>/dev/null || wait "${pids[0]}" 2>/dev/null || true
            running=$((running - 1))
        fi
    done

    for pid in "${pids[@]}"; do
        wait "$pid" 2>/dev/null || true
    done

    for name in "${names[@]}"; do
        local st="FAIL"
        [[ -f "$tmpdir/$name.status" ]] && st="$(cat "$tmpdir/$name.status")"
        if [[ "$st" == "OK" ]]; then
            ok "$name (instalado/atualizado)"
            CNT_INSTALLED=$((CNT_INSTALLED + 1))
        else
            fail "$name (erro no go install — veja $LOG_FILE)"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("$name")
        fi
    done

    rm -rf "$tmpdir"
}

install_trufflehog_bin() {
    if [[ "$MODE" == "check" ]]; then
        if command -v trufflehog >/dev/null 2>&1; then
            ok "trufflehog ($(command -v trufflehog))"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
        else
            fail "trufflehog (faltando)"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("trufflehog")
        fi
        return 0
    fi

    if [[ "$MODE" != "update" ]] && command -v trufflehog >/dev/null 2>&1; then
        ok "trufflehog (já instalado)"
        CNT_SKIPPED=$((CNT_SKIPPED + 1))
        return 0
    fi

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b $HOME/.local/bin"
        return 0
    fi

    info "Instalando trufflehog (binário oficial em ~/.local/bin)..."
    if curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b "$HOME/.local/bin" >> "$LOG_FILE" 2>&1; then
        ok "trufflehog (instalado em $HOME/.local/bin/trufflehog)"
        CNT_INSTALLED=$((CNT_INSTALLED + 1))
    else
        fail "trufflehog (erro no instalador oficial — veja $LOG_FILE)"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("trufflehog")
    fi
}

install_python_tools() {
    header "Python Bug Bounty Tools (pipx)"
    if ! command -v pipx >/dev/null 2>&1; then
        warn "pipx não encontrado. Instale com: sudo apt install -y pipx && pipx ensurepath"
        if [[ "$MODE" == "check" ]]; then
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("pipx")
        fi
        return 0
    fi

    for entry in "${PIPX_TOOLS[@]}"; do
        local name="${entry%%:*}"
        local spec="${entry#*:}"
        local lower_name
        lower_name="$(to_lower "$name")"

        if [[ "$MODE" == "check" ]]; then
            if command -v "$name" >/dev/null 2>&1 || command -v "$lower_name" >/dev/null 2>&1; then
                ok "$name (instalado)"
                CNT_SKIPPED=$((CNT_SKIPPED + 1))
            else
                fail "$name (faltando)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$name")
            fi
            continue
        fi

        if [[ "$MODE" != "update" ]] && (command -v "$name" >/dev/null 2>&1 || command -v "$lower_name" >/dev/null 2>&1); then
            ok "$name (já instalado)"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
            continue
        fi

        if [[ "$DRY_RUN" == true ]]; then
            info "[DRY-RUN] pipx install --force $spec"
            continue
        fi

        info "Instalando $name via pipx..."
        if pipx install --force "$spec" >> "$LOG_FILE" 2>&1; then
            ok "$name (instalado via pipx)"
            CNT_INSTALLED=$((CNT_INSTALLED + 1))
        else
            fail "$name (erro pipx — veja $LOG_FILE)"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("$name")
        fi
    done
}

resolve_prebuilt_spec() {
    local spec="$1"
    case "$spec" in
        x8-auto)
            case "$OS_TYPE/$ARCH_TYPE" in
                linux/amd64|wsl/amd64) echo "bin-gz:https://github.com/Sh1Yo/x8/releases/latest/download/x86_64-linux-x8.gz" ;;
                macos/arm64)           echo "bin-gz:https://github.com/Sh1Yo/x8/releases/latest/download/aarch64-apple-darwin-x8.gz" ;;
                macos/amd64)           echo "bin-gz:https://github.com/Sh1Yo/x8/releases/latest/download/x86_64-apple-darwin-x8.gz" ;;
                *)                     echo "git:https://github.com/Sh1Yo/x8.git" ;;
            esac
            ;;
        findomain-auto)
            case "$OS_TYPE/$ARCH_TYPE" in
                linux/amd64|wsl/amd64) echo "bin-zip:https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux.zip" ;;
                linux/arm64|wsl/arm64) echo "bin-zip:https://github.com/Findomain/Findomain/releases/latest/download/findomain-aarch64.zip" ;;
                macos/*)               echo "bin-zip:https://github.com/Findomain/Findomain/releases/latest/download/findomain-osx.zip" ;;
                *)                     echo "findomain" ;;
            esac
            ;;
        *)
            echo "$spec"
            ;;
    esac
}

install_rust_tools() {
    header "Rust & Precompiled Binaries ($OS_TYPE/$ARCH_TYPE)"
    for entry in "${RUST_TOOLS[@]}"; do
        local name="${entry%%:*}"
        local crate
        crate="$(resolve_prebuilt_spec "${entry#*:}")"

        if [[ "$MODE" == "check" ]]; then
            if command -v "$name" >/dev/null 2>&1; then
                ok "$name ($(command -v "$name"))"
                CNT_SKIPPED=$((CNT_SKIPPED + 1))
            else
                fail "$name (faltando)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$name")
            fi
            continue
        fi

        if [[ "$MODE" != "update" ]] && command -v "$name" >/dev/null 2>&1; then
            ok "$name (já instalado)"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
            continue
        fi

        if [[ "$DRY_RUN" == true ]]; then
            if [[ "$crate" == bin-gz:* ]]; then
                info "[DRY-RUN] curl -fsSL ${crate#bin-gz:} | gzip -dc > $HOME/.local/bin/$name"
            elif [[ "$crate" == bin-zip:* ]]; then
                info "[DRY-RUN] curl -fsSL ${crate#bin-zip:} && unzip -> $HOME/.local/bin/$name"
            elif [[ "$crate" == git:* ]]; then
                info "[DRY-RUN] cargo install --git ${crate#git:}"
            else
                info "[DRY-RUN] cargo install $crate"
            fi
            continue
        fi

        if [[ "$crate" == bin-gz:* ]]; then
            info "Baixando binário oficial de $name em ~/.local/bin..."
            local tmp_gz
            tmp_gz="$(mktemp)"
            TMP_PATHS+=("$tmp_gz")
            if curl -fsSL "${crate#bin-gz:}" -o "$tmp_gz" 2>> "$LOG_FILE" \
                && gzip -dc "$tmp_gz" > "$HOME/.local/bin/$name" 2>> "$LOG_FILE"; then
                chmod +x "$HOME/.local/bin/$name"
                ok "$name (instalado em $HOME/.local/bin/$name)"
                CNT_INSTALLED=$((CNT_INSTALLED + 1))
            else
                fail "$name (erro ao baixar binário — veja $LOG_FILE)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$name")
            fi
            rm -f "$tmp_gz"
            continue
        fi

        if [[ "$crate" == bin-zip:* ]]; then
            info "Baixando binário zip oficial de $name em ~/.local/bin..."
            local tmp_dir
            tmp_dir="$(mktemp -d)"
            TMP_PATHS+=("$tmp_dir")
            if curl -fsSL "${crate#bin-zip:}" -o "$tmp_dir/$name.zip" 2>> "$LOG_FILE" \
                && unzip -oq "$tmp_dir/$name.zip" -d "$tmp_dir/out" 2>> "$LOG_FILE"; then
                local found_bin
                found_bin="$(find "$tmp_dir/out" -type f -name "$name" | head -n 1)"
                if [[ -n "$found_bin" ]]; then
                    cp -f "$found_bin" "$HOME/.local/bin/$name"
                    chmod +x "$HOME/.local/bin/$name"
                    ok "$name (instalado em $HOME/.local/bin/$name)"
                    CNT_INSTALLED=$((CNT_INSTALLED + 1))
                else
                    fail "$name (binário não encontrado dentro do zip)"
                    CNT_FAILED=$((CNT_FAILED + 1))
                    FAILED_TOOLS+=("$name")
                fi
            else
                fail "$name (erro ao baixar/extrair zip — veja $LOG_FILE)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$name")
            fi
            rm -rf "$tmp_dir"
            continue
        fi

        if command -v cargo >/dev/null 2>&1; then
            info "Instalando $name via cargo..."
            local cargo_rc=0
            if [[ "$crate" == git:* ]]; then
                cargo install --git "${crate#git:}" >> "$LOG_FILE" 2>&1 || cargo_rc=$?
            else
                cargo install "$crate" >> "$LOG_FILE" 2>&1 || cargo_rc=$?
            fi
            if [[ $cargo_rc -eq 0 ]]; then
                ok "$name (instalado via cargo)"
                CNT_INSTALLED=$((CNT_INSTALLED + 1))
            else
                fail "$name (erro cargo — veja $LOG_FILE)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("$name")
            fi
        else
            warn "cargo não encontrado; instale $name via apt ou rustup."
        fi
    done
}

install_git_tools() {
    local dest="$GIT_TOOLS_DIR"
    local venv="$dest/.venv"
    header "Git CLI Tools ($dest)"
    mkdir -p "$dest" "$HOME/.local/bin"

    # Cria venv compartilhado para scripts Python clonados (se não estiver em --check/--dry-run)
    if [[ "$MODE" != "check" ]] && [[ "$DRY_RUN" != true ]] && [[ ! -x "$venv/bin/python3" ]]; then
        info "Criando venv Python em $venv..."
        python3 -m venv "$venv" >> "$LOG_FILE" 2>&1 || warn "Não foi possível criar venv em $venv"
    fi

    for entry in "${GIT_TOOLS[@]}"; do
        local name repo entrypoint wrapper
        IFS='|' read -r name repo entrypoint wrapper <<< "$entry"
        local target="$dest/$name"

        if [[ "$MODE" == "check" ]]; then
            if [[ -d "$target/.git" ]]; then
                if [[ -n "$wrapper" && ! -x "$HOME/.local/bin/$wrapper" ]]; then
                    warn "$name ($target — wrapper '$wrapper' faltando)"
                else
                    ok "$name ($target${wrapper:+ -> $wrapper})"
                fi
                CNT_SKIPPED=$((CNT_SKIPPED + 1))
            else
                fail "$name (faltando em $target)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("git:$name")
            fi
            continue
        fi

        local changed=false
        if [[ -d "$target/.git" ]]; then
            if [[ "$MODE" == "update" ]]; then
                if [[ "$DRY_RUN" == true ]]; then
                    info "[DRY-RUN] git -C $target pull --ff-only"
                else
                    git -C "$target" pull --ff-only >> "$LOG_FILE" 2>&1 \
                        && ok "$name (atualizado)" || warn "$name (falha no git pull)"
                    CNT_INSTALLED=$((CNT_INSTALLED + 1))
                    changed=true
                fi
            else
                ok "$name (já clonado)"
                CNT_SKIPPED=$((CNT_SKIPPED + 1))
            fi
        else
            if [[ "$DRY_RUN" == true ]]; then
                info "[DRY-RUN] git clone --depth 1 $repo $target"
                continue
            fi
            info "Clonando $name..."
            if git clone --depth 1 "$repo" "$target" >> "$LOG_FILE" 2>&1; then
                ok "$name (clonado em $target)"
                CNT_INSTALLED=$((CNT_INSTALLED + 1))
                changed=true
            else
                fail "$name (erro ao clonar $repo)"
                CNT_FAILED=$((CNT_FAILED + 1))
                FAILED_TOOLS+=("git:$name")
                continue
            fi
        fi

        # Instala requirements.txt no venv e cria wrapper executável em ~/.local/bin/
        if [[ "$DRY_RUN" != true && -n "$entrypoint" && -n "$wrapper" ]]; then
            local py_bin="$venv/bin/python3"
            [[ -x "$py_bin" ]] || py_bin="python3"
            if [[ "$changed" == true || ! -x "$HOME/.local/bin/$wrapper" ]]; then
                if [[ -f "$target/requirements.txt" && -x "$venv/bin/pip" ]]; then
                    "$venv/bin/pip" install -q -r "$target/requirements.txt" >> "$LOG_FILE" 2>&1 \
                        || warn "$name: algumas deps de requirements.txt tiveram aviso (veja $LOG_FILE)"
                fi
                cat > "$HOME/.local/bin/$wrapper" <<EOF
#!/usr/bin/env bash
exec "$py_bin" "$target/$entrypoint" "\$@"
EOF
                chmod +x "$HOME/.local/bin/$wrapper"
                ok "wrapper criado: $wrapper -> $target/$entrypoint"
            fi
        fi
    done
}

# ==============================================================================
#  [05] SYMLINKS, VERIFICAÇÃO (--verify) & CONFIGURAÇÃO DE AMBIENTE
# ==============================================================================
create_convenience_symlinks() {
    [[ "$DRY_RUN" == true || "$MODE" == "check" ]] && return 0
    # Se rodou via curl|bash, salva cópia local em $BUGTOOLS_HOME/bugtools.sh para o symlink funcionar
    if [[ ! -f "$SCRIPT_PATH" ]]; then
        mkdir -p "$(dirname "$SCRIPT_PATH")"
        if curl -fsSL "$REPO_RAW_URL" -o "$SCRIPT_PATH" 2>> "$LOG_FILE"; then
            chmod +x "$SCRIPT_PATH"
        fi
    fi
    if [[ -f "$SCRIPT_PATH" && ! -e "$HOME/.local/bin/bugtools" ]]; then
        ln -sf "$SCRIPT_PATH" "$HOME/.local/bin/bugtools"
        ok "symlink criado: bugtools -> $SCRIPT_PATH"
    fi
    if command -v kiterunner >/dev/null 2>&1 && [[ ! -e "$HOME/.local/bin/kr" ]]; then
        ln -sf "$(command -v kiterunner)" "$HOME/.local/bin/kr"
        ok "symlink criado: kr -> $(command -v kiterunner)"
    fi
    if command -v Web-Cache-Vulnerability-Scanner >/dev/null 2>&1 && [[ ! -e "$HOME/.local/bin/wcvs" ]]; then
        ln -sf "$(command -v Web-Cache-Vulnerability-Scanner)" "$HOME/.local/bin/wcvs"
        ok "symlink criado: wcvs -> $(command -v Web-Cache-Vulnerability-Scanner)"
    fi
}

verify_tools() {
    header "Smoke-Test Real (--verify)"
    local tests=(
        "pdtm -version"
        "subfinder -version"
        "httpx -version"
        "nuclei -version"
        "naabu -version"
        "katana -version"
        "dnsx -version"
        "tlsx -version"
        "ffuf -V"
        "dalfox version"
        "jsluice -h"
        "nomore403 --help"
        "shortscan --help"
        "kr --help"
        "wcvs -h"
        "socialhunter -h"
        "trufflehog --version"
        "gitleaks version"
        "x8 --version"
        "findomain --version"
        "rustscan --version"
        "bbot --version"
        "waymore -h"
        "arjun -h"
        "inql --help"
        "clairvoyance --help"
        "ghauri --version"
        "git-dumper --help"
        "corsy -h"
        "smuggler -h"
        "sstimap -h"
        "jwt-tool -h"
        "graphql-cop -h"
    )
    local pass=0 fail_cnt=0
    for t in "${tests[@]}"; do
        local bin="${t%% *}"
        if command -v "$bin" >/dev/null 2>&1 && run_with_timeout 10 bash -c "$t" >/dev/null 2>&1; then
            ok "$bin (executável OK)"
            pass=$((pass + 1))
        else
            fail "$bin (falha no smoke-test: $t)"
            fail_cnt=$((fail_cnt + 1))
            FAILED_TOOLS+=("$bin")
        fi
    done
    CNT_SKIPPED=$pass
    CNT_FAILED=$fail_cnt
}

install_gf_patterns() {
    header "Gf-Patterns (~/.gf)"
    local gf_dir="$HOME/.gf"
    mkdir -p "$gf_dir"

    local count
    count="$(find "$gf_dir" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"

    if [[ "$MODE" == "check" ]]; then
        if [[ "$count" -gt 0 ]]; then
            ok "Gf-Patterns ($count padrões em $gf_dir)"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
        else
            fail "Gf-Patterns (nenhum padrão em $gf_dir)"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("gf-patterns")
        fi
        return 0
    fi

    if [[ "$MODE" != "update" ]] && [[ "$count" -gt 10 ]]; then
        ok "Gf-Patterns já configurados ($count padrões)"
        CNT_SKIPPED=$((CNT_SKIPPED + 1))
        return 0
    fi

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] Clonar 1ndianl33t/Gf-Patterns -> $gf_dir/"
        return 0
    fi

    local tmp
    tmp="$(mktemp -d)"
    TMP_PATHS+=("$tmp")
    if git clone --depth 1 https://github.com/1ndianl33t/Gf-Patterns.git "$tmp/Gf-Patterns" >> "$LOG_FILE" 2>&1; then
        cp -f "$tmp"/Gf-Patterns/*.json "$gf_dir/" 2>/dev/null || true
        count="$(find "$gf_dir" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
        ok "Gf-Patterns instalados ($count padrões em $gf_dir)"
        CNT_INSTALLED=$((CNT_INSTALLED + 1))
    else
        fail "Falha ao clonar Gf-Patterns"
        CNT_FAILED=$((CNT_FAILED + 1))
        FAILED_TOOLS+=("gf-patterns")
    fi
    rm -rf "$tmp"
}

install_wordlists() {
    header "Resolvers DNS & Wordlists ($WORDLIST_DIR)"
    local resolvers="$WORDLIST_DIR/resolvers.txt"

    if [[ "$MODE" == "check" ]]; then
        if [[ -s "$resolvers" ]]; then
            ok "resolvers.txt ($(wc -l < "$resolvers") resolvers)"
            CNT_SKIPPED=$((CNT_SKIPPED + 1))
        else
            fail "resolvers.txt (faltando em $resolvers)"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("resolvers.txt")
        fi
        if [[ -d "/usr/share/seclists" ]] || [[ -d "$WORDLIST_DIR/SecLists" ]]; then
            ok "SecLists encontrado"
        else
            warn "SecLists não encontrado (instale com: sudo apt install -y seclists)"
        fi
        return 0
    fi

    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] Baixar trickest/resolvers -> $resolvers"
        return 0
    fi

    if [[ ! -s "$resolvers" ]] || [[ "$MODE" == "update" ]]; then
        info "Baixando resolvers DNS confiáveis (trickest/resolvers)..."
        if curl -fsSL "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt" -o "$resolvers" 2>> "$LOG_FILE"; then
            ok "resolvers.txt atualizado ($(wc -l < "$resolvers") linhas)"
            CNT_INSTALLED=$((CNT_INSTALLED + 1))
        else
            fail "Falha ao baixar resolvers.txt"
            CNT_FAILED=$((CNT_FAILED + 1))
            FAILED_TOOLS+=("resolvers.txt")
        fi
    else
        ok "resolvers.txt já presente ($(wc -l < "$resolvers") linhas)"
        CNT_SKIPPED=$((CNT_SKIPPED + 1))
    fi
}

configure_shell_path() {
    header "Configuração de PATH (evita conflito httpx Python vs Go)"
    local snippet='export PATH="$HOME/.pdtm/go/bin:$HOME/go/bin:$HOME/.local/go/bin:$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"'
    local marker="# bugtools-path"

    for rc in "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.profile"; do
        [[ -f "$rc" ]] || continue
        if grep -qE "# (bugtools-path|bugbounty-tools-path)" "$rc"; then
            ok "PATH já configurado em $rc"
        else
            if [[ "$DRY_RUN" == true ]]; then
                info "[DRY-RUN] Adicionar PATH em $rc"
            else
                printf '\n%s\n%s\n' "$marker" "$snippet" >> "$rc"
                ok "PATH adicionado em $rc (recarregue com: source $rc)"
            fi
        fi
    done

    local fish_cfg="$HOME/.config/fish/config.fish"
    if [[ -f "$fish_cfg" ]]; then
        if grep -qF "$marker" "$fish_cfg"; then
            ok "PATH já configurado em $fish_cfg"
        elif [[ "$DRY_RUN" == true ]]; then
            info "[DRY-RUN] Adicionar PATH em $fish_cfg"
        else
            printf '\n%s\nfish_add_path -p "$HOME/.pdtm/go/bin" "$HOME/go/bin" "$HOME/.local/go/bin" "$HOME/.local/bin" "$HOME/.cargo/bin"\n' "$marker" >> "$fish_cfg"
            ok "PATH adicionado em $fish_cfg"
        fi
    fi
}

list_all_tools() {
    echo -e "${BOLD}Categorias e Ferramentas Gerenciadas ($OS_TYPE/$ARCH_TYPE via $PKG_MGR):${RESET}\n"
    echo -e "${CYAN}[bootstrap]${RESET}  Go (>=1.22 user-local), Python3 + venv + pipx, Rust/Cargo (rustup), gcc/git/curl"
    echo -e "${CYAN}[deps]${RESET}       ${SYS_DEPS_KEYS[*]}"
    echo -e "${CYAN}[pd]${RESET}         pdtm + $(printf '%s ' "${PD_CORE_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[recon]${RESET}      $(printf '%s ' "${GO_RECON_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[crawl]${RESET}      $(printf '%s ' "${GO_CRAWL_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[fuzz]${RESET}       $(printf '%s ' "${GO_FUZZ_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[vuln]${RESET}       $(printf '%s ' "${GO_VULN_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[js]${RESET}         $(printf '%s ' "${GO_JS_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[utils]${RESET}      $(printf '%s ' "${GO_UTILS_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[python]${RESET}     $(printf '%s ' "${PIPX_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[rust]${RESET}       $(printf '%s ' "${RUST_TOOLS[@]%%:*}")"
    echo -e "${CYAN}[git]${RESET}        $(printf '%s ' "${GIT_TOOLS[@]%%|*}")"
    echo -e "${CYAN}[gf]${RESET}         Gf-Patterns (~/.gf/*.json)"
    echo -e "${CYAN}[wordlists]${RESET}  trickest/resolvers -> $WORDLIST_DIR/resolvers.txt"
}

init_api_key_templates() {
    header "Inicializando Templates de API Keys (chmod 600 — sem sobrescrever existentes)"
    local created=0 skipped=0

    _write_template() {
        local label="$1" path="$2" content="$3"
        mkdir -p "$(dirname "$path")"
        if [[ -s "$path" ]]; then
            ok "$label -> já existe ($path)"
            skipped=$((skipped + 1))
            return 0
        fi
        if [[ "$DRY_RUN" == true ]]; then
            info "[DRY-RUN] Criar template $label -> $path"
            return 0
        fi
        printf '%s\n' "$content" > "$path"
        chmod 600 "$path"
        ok "$label -> template criado ($path)"
        created=$((created + 1))
    }

    _write_template "subfinder" "$HOME/.config/subfinder/provider-config.yaml" \
"# Subfinder API keys (https://docs.projectdiscovery.io/tools/subfinder/install#post-install-configuration)
shodan: []
censys: []
virustotal: []
securitytrails: []
chaos: []
github: []
bevigil: []
fullhunt: []"

    _write_template "uncover" "$HOME/.config/uncover/provider-config.yaml" \
"# Uncover search engine API keys
shodan: []
censys: []
fofa: []
quake: []
hunter: []
zoomeye: []"

    _write_template "notify" "$HOME/.config/notify/provider-config.yaml" \
"# Notify webhook config (Discord / Slack / Telegram)
discord:
  - id: \"bugtools\"
    discord_channel: \"recon\"
    discord_username: \"BugTools\"
    discord_format: \"{{data}}\"
    discord_webhook_url: \"\""

    _write_template "amass" "$HOME/.config/amass/datasources.yaml" \
"# OWASP Amass data source credentials
datasources:
  - name: Shodan
    creds:
      account:
        apikey: \"\"
  - name: VirusTotal
    creds:
      account:
        apikey: \"\""

    _write_template "haktrails" "$HOME/.config/haktools/haktrails-config.yml" \
"# SecurityTrails API key for haktrails
securitytrails:
  key: \"\""

    _write_template "bbot" "$HOME/.config/bbot/secrets.yml" \
"# BBOT module API keys
modules:
  shodan_dns:
    api_key: \"\"
  virustotal:
    api_key: \"\"
  securitytrails:
    api_key: \"\""

    echo ""
    info "Templates criados: ${GREEN}${created}${RESET} | Já existentes: ${CYAN}${skipped}${RESET}"
    info "Para Shodan CLI: rode 'shodan init <SUA_CHAVE>' | Para ProjectDiscovery Cloud: 'pdtm -auth'"
}

check_api_keys() {
    header "Auditoria de API Keys (nenhum segredo é exibido)"
    local found=0 missing=0

    _check_key_file() {
        local label="$1" path="$2"
        if [[ -s "$path" ]]; then
            ok "$label -> configurado ($path)"
            found=$((found + 1))
        else
            warn "$label -> ausente/vazio ($path)"
            missing=$((missing + 1))
        fi
    }

    _check_key_file "subfinder"  "$HOME/.config/subfinder/provider-config.yaml"
    _check_key_file "uncover"    "$HOME/.config/uncover/provider-config.yaml"
    _check_key_file "notify"     "$HOME/.config/notify/provider-config.yaml"
    _check_key_file "amass"      "$HOME/.config/amass/datasources.yaml"
    _check_key_file "shodan"     "$HOME/.shodan/api_key"
    _check_key_file "haktrails"  "$HOME/.config/haktools/haktrails-config.yml"
    _check_key_file "bbot"       "$HOME/.config/bbot/secrets.yml"

    if [[ -n "${PDCP_API_KEY:-}" ]] || [[ -s "$HOME/.pdcp/credentials.yaml" ]]; then
        ok "ProjectDiscovery Cloud (PDCP/chaos) -> configurado"
        found=$((found + 1))
    else
        warn "ProjectDiscovery Cloud (PDCP/chaos) -> ausente (export PDCP_API_KEY=... ou pdtm -auth)"
        missing=$((missing + 1))
    fi

    if [[ -n "${GITHUB_TOKEN:-}" ]] || (command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1); then
        ok "GitHub API (pdtm / github-subdomains) -> autenticado"
        found=$((found + 1))
    else
        warn "GitHub API -> não autenticado (rode 'gh auth login' ou export GITHUB_TOKEN=...)"
        missing=$((missing + 1))
    fi

    echo ""
    info "Resumo API Keys: ${GREEN}${found} configuradas${RESET} | ${YELLOW}${missing} pendentes${RESET}"
    info "Dica: adicione suas chaves gratuitas (Shodan, Censys, VirusTotal, SecurityTrails, Chaos) para multiplicar os resultados de recon."
}

apply_profile() {
    case "$PROFILE" in
        full)    CATEGORIES="all" ;;
        minimal) CATEGORIES="bootstrap,pd,fuzz,utils,wordlists" ;;
        web)     CATEGORIES="bootstrap,pd,crawl,fuzz,vuln,js,utils,gf,wordlists" ;;
        api)     CATEGORIES="bootstrap,pd,fuzz,js,python,rust,git" ;;
        cloud)   CATEGORIES="bootstrap,pd,recon,js,git" ;;
        *)
            fail "Perfil desconhecido: '$PROFILE' (use: full, minimal, web, api, cloud)"
            safe_exit 1; return 1
            ;;
    esac
}

doctor_check() {
    header "BugTools Doctor — Diagnóstico Completo do Ambiente"
    local issues=0

    # 1. Plataforma & Shell
    ok "Plataforma: $OS_TYPE/$ARCH_TYPE | Package Manager: $PKG_MGR | Shell: ${SHELL:-unknown}"

    # 2. Runtimes
    if go_version_ok; then
        ok "Go: $(go version | awk '{print $3}') ($(command -v go))"
    else
        fail "Go: ausente ou < 1.22 (rode 'bugtools --category bootstrap')"
        issues=$((issues + 1))
    fi

    if command -v python3 >/dev/null 2>&1 && command -v pipx >/dev/null 2>&1; then
        ok "Python: $(python3 --version 2>&1) + pipx $(pipx --version 2>&1)"
    else
        warn "Python3 ou pipx ausente (rode 'bugtools --category bootstrap')"
        issues=$((issues + 1))
    fi

    if command -v cargo >/dev/null 2>&1; then
        ok "Rust/Cargo: $(cargo --version 2>&1)"
    else
        warn "Rust/Cargo ausente (rode 'bugtools --category bootstrap')"
    fi

    # 3. Conflito httpx Python vs Go
    if is_pd_httpx; then
        ok "httpx: ProjectDiscovery Go ($(command -v httpx)) — sem conflito com Python httpx"
    elif command -v httpx >/dev/null 2>&1; then
        fail "httpx: aponta para $(command -v httpx) (possível Python httpx! Rode 'bugtools --configure-path')"
        issues=$((issues + 1))
    else
        warn "httpx: não encontrado no PATH"
        issues=$((issues + 1))
    fi

    # 4. massdns + resolvers
    if command -v massdns >/dev/null 2>&1; then
        ok "massdns: $(command -v massdns)"
    else
        warn "massdns: ausente (puredns/shuffledns precisam dele — rode 'bugtools --category deps')"
        issues=$((issues + 1))
    fi

    if [[ -s "$WORDLIST_DIR/resolvers.txt" ]]; then
        ok "resolvers.txt: $(wc -l < "$WORDLIST_DIR/resolvers.txt" | tr -d ' ') resolvers em $WORDLIST_DIR/resolvers.txt"
    else
        warn "resolvers.txt: ausente (rode 'bugtools --category wordlists')"
    fi

    # 5. File descriptors (ulimit -n)
    local fd_limit
    fd_limit="$(ulimit -n 2>/dev/null || echo 0)"
    if [[ "$fd_limit" =~ ^[0-9]+$ ]] && [[ "$fd_limit" -ge 4096 ]]; then
        ok "ulimit -n: $fd_limit (bom para scans concorrentes)"
    else
        warn "ulimit -n: $fd_limit (recomendado >= 4096 para naabu/httpx/katana; ajuste com 'ulimit -n 65535')"
    fi

    # 6. Espaço livre em disco
    local avail_kb
    avail_kb="$(df -Pk "$HOME" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [[ "$avail_kb" =~ ^[0-9]+$ ]]; then
        local avail_gb=$(( avail_kb / 1024 / 1024 ))
        if [[ "$avail_gb" -ge 3 ]]; then
            ok "Espaço livre em \$HOME: ~${avail_gb}GB"
        else
            warn "Espaço livre em \$HOME baixo (~${avail_gb}GB; recomendado >= 3GB)"
            issues=$((issues + 1))
        fi
    fi

    # 7. Conectividade GitHub / Go
    if curl -fsSI --max-time 5 https://github.com >/dev/null 2>&1; then
        ok "Conectividade HTTPS (github.com): OK"
    else
        fail "Conectividade HTTPS (github.com): falhou"
        issues=$((issues + 1))
    fi

    # 8. GitHub API Auth (evita rate limit no pdtm)
    if [[ -n "${GITHUB_TOKEN:-}" ]]; then
        ok "GitHub API Token: configurado (sem rate-limit 403 no pdtm)"
    else
        warn "GitHub API Token: ausente (pdtm pode sofrer rate-limit anônimo; rode 'gh auth login')"
    fi

    echo ""
    if [[ $issues -eq 0 ]]; then
        ok "Ambiente saudável! Nenhuma pendência crítica encontrada."
    else
        warn "Doctor encontrou $issues ponto(s) de atenção listados acima."
    fi
}

self_update_bugtools() {
    header "BugTools Self-Update"
    if [[ "$DRY_RUN" == true ]]; then
        info "[DRY-RUN] Baixar $REPO_RAW_URL -> $SCRIPT_PATH"
        return 0
    fi

    local tmp_script
    tmp_script="$(mktemp)"
    TMP_PATHS+=("$tmp_script")

    info "Verificando versão mais recente em $REPO_RAW_URL..."
    if ! curl -fsSL "$REPO_RAW_URL" -o "$tmp_script" 2>> "$LOG_FILE"; then
        fail "Falha ao baixar atualização de $REPO_RAW_URL"
        rm -f "$tmp_script"
        return 1
    fi

    if ! bash -n "$tmp_script" 2>> "$LOG_FILE"; then
        fail "Arquivo baixado falhou na validação de sintaxe (bash -n). Abortando."
        rm -f "$tmp_script"
        return 1
    fi

    local new_ver
    new_ver="$(sed -n 's/^TOOL_VERSION="\([^"]*\)".*/\1/p' "$tmp_script" | head -n 1)"
    mkdir -p "$(dirname "$SCRIPT_PATH")"
    cp -f "$tmp_script" "$SCRIPT_PATH"
    chmod +x "$SCRIPT_PATH"
    rm -f "$tmp_script"

    if [[ "$new_ver" == "$TOOL_VERSION" ]]; then
        ok "${TOOL_NAME} já está na versão mais recente (v${TOOL_VERSION})"
    else
        ok "${TOOL_NAME} atualizado: v${TOOL_VERSION} -> v${new_ver:-latest} ($SCRIPT_PATH)"
    fi
}

# Helper para sair sem fechar o terminal se o script foi chamado via 'source'
safe_exit() {
    local code="${1:-0}"
    if [[ -n "${BASH_SOURCE[0]:-}" && "${BASH_SOURCE[0]}" != "$0" ]]; then
        return "$code"
    fi
    exit "$code"
}

# ==============================================================================
#  [06] CLI PARSER & ENTRYPOINT
# ==============================================================================
parse_args() {
    local custom_categories=false
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --check)          MODE="check"; shift ;;
            --verify)         MODE="verify"; shift ;;
            --doctor)         MODE="doctor"; shift ;;
            --self-update)    MODE="self-update"; shift ;;
            --keys)           MODE="keys"; shift ;;
            --init-keys)      MODE="init-keys"; shift ;;
            --update)         MODE="update"; shift ;;
            --list)           MODE="list"; shift ;;
            --profile)        PROFILE="${2:-full}"; shift 2 ;;
            --category)       CATEGORIES="${2:-all}"; custom_categories=true; shift 2 ;;
            --jobs)           JOBS="${2:-4}"; shift 2 ;;
            --no-apt|--no-sys-deps) INSTALL_SYS_DEPS=false; shift ;;
            --no-bootstrap)   AUTO_BOOTSTRAP=false; shift ;;
            --configure-path) CONFIGURE_PATH=true; shift ;;
            --no-path)        CONFIGURE_PATH=false; shift ;;
            --reload)         RELOAD_SHELL=true; shift ;;
            --dry-run)        DRY_RUN=true; shift ;;
            --no-banner)      SHOW_BANNER=false; shift ;;
            -v|--version)     MODE="version"; shift ;;
            -h|--help)        MODE="help"; shift ;;
            *)                echo "Opção desconhecida: $1"; usage; safe_exit 1; return 1 ;;
        esac
    done

    if [[ "$MODE" == "version" ]]; then
        echo "${TOOL_NAME} v${TOOL_VERSION}"
        safe_exit 0; return 0
    fi
    if [[ "$MODE" == "help" ]]; then
        usage
        safe_exit 0; return 0
    fi

    if ! [[ "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
        echo "Erro: --jobs deve ser um inteiro positivo (recebido: '$JOBS')"
        safe_exit 1; return 1
    fi

    if [[ "$custom_categories" != true ]]; then
        apply_profile || return 1
    fi
}

print_summary() {
    header "Resumo"
    if [[ "$MODE" == "check" ]]; then
        echo -e "  ${GREEN}Instaladas:${RESET} $CNT_SKIPPED"
        echo -e "  ${RED}Faltando:${RESET}   $CNT_FAILED"
    elif [[ "$MODE" == "verify" ]]; then
        echo -e "  ${GREEN}Passaram:${RESET} $CNT_SKIPPED | ${RED}Falharam:${RESET} $CNT_FAILED"
    else
        echo -e "  ${GREEN}Instaladas/Atualizadas:${RESET} $CNT_INSTALLED"
        echo -e "  ${CYAN}Já presentes:${RESET}           $CNT_SKIPPED"
        echo -e "  ${RED}Falhas:${RESET}                 $CNT_FAILED"
    fi

    if [[ ${#FAILED_TOOLS[@]} -gt 0 ]]; then
        echo -e "  ${YELLOW}Itens faltando/falhos:${RESET} ${FAILED_TOOLS[*]}"
    fi

    if [[ "$MODE" != "verify" ]] && ! is_pd_httpx && command -v httpx >/dev/null 2>&1; then
        warn "Atenção: 'httpx' no PATH atual aponta para $(command -v httpx) (possivelmente Python httpx)."
        echo "    Rode com --configure-path para priorizar ~/.pdtm/go/bin e ~/go/bin."
    fi
}

main() {
    parse_args "$@" || return $?
    [[ "$MODE" == "version" || "$MODE" == "help" ]] && return 0
    show_banner

    if [[ "$MODE" == "list" ]]; then
        list_all_tools
        safe_exit 0; return 0
    fi

    if [[ "$MODE" == "keys" ]]; then
        check_api_keys
        safe_exit 0; return 0
    fi

    if [[ "$MODE" == "init-keys" ]]; then
        init_api_key_templates
        safe_exit 0; return 0
    fi

    if [[ "$MODE" == "doctor" ]]; then
        doctor_check
        safe_exit 0; return 0
    fi

    if [[ "$MODE" == "self-update" ]]; then
        self_update_bugtools
        local rc=$?
        safe_exit "$rc"; return "$rc"
    fi

    if [[ "$MODE" == "verify" ]]; then
        verify_tools
        print_summary
        local rc=$(( CNT_FAILED > 0 ? 1 : 0 ))
        safe_exit "$rc"; return "$rc"
    fi

    echo -e "  ${DIM}Plataforma:${RESET} $OS_TYPE/$ARCH_TYPE ($PKG_MGR) | ${DIM}Modo:${RESET} $MODE | ${DIM}Perfil:${RESET} $PROFILE | ${DIM}Categorias:${RESET} $CATEGORIES | ${DIM}Jobs:${RESET} $JOBS"
    echo -e "  ${DIM}Log:${RESET} $LOG_FILE"

    has_category "bootstrap" && [[ "$AUTO_BOOTSTRAP" == true ]] && bootstrap_runtimes
    check_prereqs
    log_msg "=== START ${TOOL_NAME} v${TOOL_VERSION} os=$OS_TYPE/$ARCH_TYPE pkg=$PKG_MGR mode=$MODE categories=$CATEGORIES jobs=$JOBS dry_run=$DRY_RUN ==="

    has_category "deps"      && install_system_deps
    has_category "pd"        && install_pd_suite
    has_category "recon"     && { header "Recon & Subdomain Discovery (Go)"; install_go_batch "${GO_RECON_TOOLS[@]}"; }
    has_category "crawl"     && { header "Crawling & Archive URLs (Go)"; install_go_batch "${GO_CRAWL_TOOLS[@]}"; }
    has_category "fuzz"      && { header "Fuzzing & Content Discovery (Go)"; install_go_batch "${GO_FUZZ_TOOLS[@]}"; }
    has_category "vuln"      && { header "Vulnerability Scanners (Go)"; install_go_batch "${GO_VULN_TOOLS[@]}"; }
    has_category "js"        && { header "JavaScript & Secrets Analysis (Go)"; install_go_batch "${GO_JS_TOOLS[@]}"; install_trufflehog_bin; }
    has_category "utils"     && { header "Pipeline & TomNomNom Utils (Go)"; install_go_batch "${GO_UTILS_TOOLS[@]}"; }
    has_category "python"    && install_python_tools
    has_category "rust"      && install_rust_tools
    has_category "git"       && install_git_tools
    has_category "gf"        && install_gf_patterns
    has_category "wordlists" && install_wordlists
    create_convenience_symlinks

    if [[ "$CONFIGURE_PATH" == true && "$MODE" != "check" ]]; then
        configure_shell_path
    fi

    print_summary
    log_msg "=== END installed=$CNT_INSTALLED skipped=$CNT_SKIPPED failed=$CNT_FAILED ==="

    # Aplica PATH automaticamente se o script foi chamado com 'source', ou recarrega o shell com --reload
    if [[ "$MODE" != "check" && "$DRY_RUN" != true ]]; then
        if [[ "$RELOAD_SHELL" == true && -t 0 && -t 1 ]]; then
            info "Recarregando shell (${SHELL:-/bin/bash}) para ativar o novo PATH..."
            exec "${SHELL:-/bin/bash}" -l
        elif [[ "${BASH_SOURCE[0]}" == "$0" ]] && [[ ":$ORIG_PATH:" != *":$HOME/.pdtm/go/bin:"* || ":$ORIG_PATH:" != *":$HOME/.local/bin:"* ]]; then
            echo ""
            info "Dica: para ativar no terminal atual sem abrir nova aba, rode: ${BOLD}exec \$SHELL -l${RESET} (ou execute com ${BOLD}--reload${RESET})"
        fi
    fi
}

# Suporta execução direta (./bugtools.sh), via pipe (curl|bash) e via source (source ./bugtools.sh)
if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
else
    main "$@" || true
fi
