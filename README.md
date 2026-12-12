<div align="center">

![BugTools Banner](assets/banner.jpg)

**Cross-Platform Bug Bounty Toolchain Installer & Manager**

[![CI](https://github.com/MateusVerass/BugTools/actions/workflows/ci.yml/badge.svg)](https://github.com/MateusVerass/BugTools/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20WSL-brightgreen.svg)](#supported-platforms)
[![Bash](https://img.shields.io/badge/Shell-Bash%203.2%2B-orange.svg)](#quick-start)

</div>

---

> **Disclaimer:** This project is intended strictly for **authorized security testing**, **bug bounty programs**, **educational research**, and **defensive attack-surface management**. Always obtain explicit written authorization before testing any target.

## Overview

**BugTools** is a single-script, idempotent installer and manager for 100+ open-source security and reconnaissance tools, built around the [ProjectDiscovery Open Source Suite (PDTM)](https://docs.projectdiscovery.io/opensource) and widely adopted community utilities.

Key highlights:
- **Zero-dependency Linux bootstrap**: automatically installs **Go (>= 1.22 user-local)**, **Python 3 + `venv` + `pipx`**, **Rust / Cargo (`rustup`)**, and C build dependencies when missing.
- **Cross-platform**: auto-detects OS, architecture (`amd64` / `arm64`), and package manager (`apt`, `pacman`, `dnf`, `yum`, `apk`, `zypper`, `brew`).
- **Isolated Python environments**: installs PyPI CLI tools via `pipx` and manages cloned Git repositories in a dedicated virtualenv (`~/.bugtools/tools/.venv`) with global executable wrappers in `~/.local/bin/`.
- **PATH conflict prevention**: prioritizes `~/.pdtm/go/bin` and `~/go/bin` ahead of `/usr/bin` to avoid Python vs. Go `httpx` collisions.
- **Built-in auditing & verification**: includes `--check` (inventory audit) and `--verify` (real runtime smoke-test across core binaries and wrappers).

---

## Supported Platforms

| Platform | Architectures | Package Manager |
|---|---|---|
| Debian / Ubuntu / Kali / Parrot | `amd64`, `arm64` | `apt` |
| Arch / Manjaro / BlackArch | `amd64`, `arm64` | `pacman` |
| Fedora / RHEL / Rocky | `amd64`, `arm64` | `dnf` / `yum` |
| Alpine Linux | `amd64`, `arm64` | `apk` |
| openSUSE | `amd64`, `arm64` | `zypper` |
| macOS (Intel & Apple Silicon) | `amd64`, `arm64` | `brew` |
| WSL / WSL2 | `amd64`, `arm64` | Linux distro pkg mgr |

---

## Quick Start

### One-Line Install (`curl | bash`)
```bash
curl -fsSL https://raw.githubusercontent.com/MateusVerass/BugTools/main/bugtools.sh | bash
```

### Clone & Run
```bash
git clone https://github.com/MateusVerass/BugTools.git
cd BugTools
chmod +x bugtools.sh

# Full installation (runtimes + all categories + automatic shell PATH setup + auto-reload)
./bugtools.sh --reload

# Or run via source to apply PATH directly to your current shell session
source ./bugtools.sh
```

Once installed, the global `bugtools` command is linked into `~/.local/bin/bugtools`:

```bash
bugtools --list                      # Show all 14 categories and managed tools
bugtools --check                     # Audit installed vs. missing tools
bugtools --verify                    # Run runtime smoke-test on core binaries
bugtools --doctor                    # Full environment health check (Go, httpx, ulimit, disk, DNS)
bugtools --keys                      # Audit API key configs (subfinder, uncover, shodan, etc.)
bugtools --init-keys                 # Generate chmod 600 templates for missing API key configs
bugtools --profile web               # Install a curated profile (full [default], minimal, web, api, cloud)
bugtools --category pd,recon,js      # Install specific categories only
bugtools --update                    # Update PDTM, Nuclei templates, Go/pipx/Git tools
bugtools --self-update               # Update BugTools itself from GitHub
bugtools --jobs 4                    # Parallel Go builds (default: 4)
bugtools --dry-run                   # Preview actions without modifying the system
bugtools --no-sys-deps               # Skip system package manager (no sudo required)
bugtools --no-bootstrap              # Skip automatic runtime installation
```

### Installation Profiles (`--profile`)

By default, running `bugtools` installs **`full` (all categories)**. You can also pick a focused profile:

| Profile | Focus | Categories Included |
|---|---|---|
| `full` *(default)* | Everything (~100+ tools) | `all` |
| `minimal` | Fast core setup | `bootstrap,pd,fuzz,utils,wordlists` |
| `web` | Web application testing | `bootstrap,pd,crawl,fuzz,vuln,js,utils,gf,wordlists` |
| `api` | REST & GraphQL APIs | `bootstrap,pd,fuzz,js,python,rust,git` |
| `cloud` | Cloud & secrets auditing | `bootstrap,pd,recon,js,git` |

### Docker

```bash
# Build full toolchain image (default: BUGTOOLS_PROFILE=full)
docker build -t bugtools .

# Or build a lighter profile image
docker build --build-arg BUGTOOLS_PROFILE=minimal -t bugtools:minimal .

# Run interactively with a mounted workspace
docker run --rm -it -v "$(pwd):/work" bugtools
```

All BugTools state (logs, wordlists, resolvers, and cloned Git tools) is stored cleanly under `~/.bugtools` (customizable via `BUGTOOLS_HOME`).

---

## Tool Categories

| Category | Included Tools |
|---|---|
| `bootstrap` | Go (>= 1.22 user-local), Python 3 + `venv` + `pipx`, Rust/Cargo (`rustup`), `git`, `curl`, `unzip`, `gcc` |
| `deps` | `libpcap`, `massdns`, `masscan`, `prips`, `parallel`, `jq`, `git`, `curl`, `wget`, `unzip`, `nmap`, `sqlmap` |
| `pd` | `pdtm`, `subfinder`, `httpx`, `nuclei` (+ templates), `naabu`, `katana`, `dnsx`, `tlsx`, `alterx`, `shuffledns`, `asnmap`, `mapcidr`, `cdncheck`, `cloudlist`, `uncover`, `urlfinder`, `interactsh-client`, `cvemap`, `notify`, `proxify`, `chaos`, `tldfinder` |
| `recon` | `amass`, `assetfinder`, `puredns`, `github-subdomains`, `hakrevdns`, `haktrails`, `cero`, `metabigor`, `s3scanner`, `gowitness`, `smap` |
| `crawl` | `gau`, `waybackurls`, `gospider`, `hakrawler`, `cariddi` |
| `fuzz` | `ffuf`, `gobuster`, `nomore403`, `shortscan`, `kiterunner` (`kr`) |
| `vuln` | `dalfox`, `kxss`, `Gxss`, `airixss`, `crlfuzz`, `subzy`, `subjack`, `jaeles`, `Web-Cache-Vulnerability-Scanner` (`wcvs`), `socialhunter` |
| `js` | `jsluice`, `subjs`, `getJS`, `mantra`, `gitleaks`, `trufflehog`, `git-hound` |
| `utils` | `anew`, `unfurl`, `qsreplace`, `gf`, `httprobe`, `meg`, `gron`, `fff`, `rush` |
| `python` | `bbot`, `waymore`, `wafw00f`, `arjun`, `uro`, `dirsearch`, `xnLinkFinder`, `inql`, `clairvoyance`, `commix`, `ghauri`, `paramspider`, `dnsgen`, `certstream`, `shodan`, `bbrf`, `git-dumper` |
| `rust` | `feroxbuster`, `x8`, `findomain`, `rustscan` |
| `git` | `Corsy`, `smuggler`, `jwt_tool`, `cloud_enum`, `SecretFinder`, `SSRFmap`, `SSTImap`, `XSStrike`, `LinkFinder`, `graphql-cop`, `KingOfBugBountyTips` (with auto-wrappers in `~/.local/bin/`) |
| `gf` | Community `Gf-Patterns` installed into `~/.gf/` |
| `wordlists` | Trusted DNS resolvers (`trickest/resolvers`) saved to `~/.bugtools/wordlists/resolvers.txt` |

---

## Example Recon & Assessment Workflows

> Replace `example.com` with an **authorized in-scope target**.

### 1. Passive & Active Subdomain Discovery
```bash
# Combine passive sources, deduplicate, and probe live HTTP services
subfinder -d example.com -all -silent | anew subs.txt
assetfinder --subs-only example.com | anew subs.txt
findomain -t example.com -q | anew subs.txt

# Resolve DNS and check live web assets with tech detection
cat subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect -o live.txt
```

### 2. Permutation & Wildcard-Filtered Resolution
```bash
cat subs.txt | alterx -silent | puredns resolve -r ~/.bugtools/wordlists/resolvers.txt -w resolved.txt
```

### 3. Crawling, Archive Mining & URL Deduplication
```bash
# Gather historical + live crawled URLs and deduplicate similar endpoints
cat live.txt | awk '{print $1}' | katana -silent -d 3 -jc | anew urls.txt
cat subs.txt | gau --threads 5 | anew urls.txt
cat urls.txt | uro > urls_clean.txt
```

### 4. JavaScript Endpoint & Secret Auditing
```bash
# Extract JS files and parse endpoints/secrets with AST analysis
grep -E '\.js($|\?)' urls_clean.txt | httpx -silent -mc 200 -o js_live.txt
cat js_live.txt | jsluice urls | jq -r '.url' | sort -u > js_endpoints.txt
cat js_live.txt | jsluice secrets | jq .
```

### 5. Automated Template & Exposure Auditing
```bash
# Run Nuclei community templates against live hosts
nuclei -l live.txt -severity critical,high,medium -silent -o nuclei_findings.txt

# Check TLS certificate SANs and port exposure
cat subs.txt | tlsx -san -cn -silent | anew tls_hosts.txt
naabu -list subs.txt -top-ports 1000 -silent | httpx -silent
```

### 6. Recursive Attack Surface Mapping
```bash
# Full recursive passive/active asset inventory with BBOT
bbot -t example.com -p subdomain-enum web-basic -o ./bbot_out
```

### 7. Local Repository Secret Scanning (Defensive CI/CD)
```bash
gitleaks detect --source . --no-git
trufflehog filesystem . --only-verified
```

---

## References & Credits

- [ProjectDiscovery Open Source](https://docs.projectdiscovery.io/opensource)
- [KingOfBugBountyTips](https://github.com/KingOfBugbounty/KingOfBugBountyTips)
- [TomNomNom Tools](https://github.com/tomnomnom)
- All open-source maintainers whose tools make security research possible.

## License

Released under the [MIT License](LICENSE).
