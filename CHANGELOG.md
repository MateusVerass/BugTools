# Changelog

All notable changes to **BugTools** are documented in this file.

## [3.0.0] - 2026-12-12
### Added
- **Installation Profiles (`--profile`)**: `full` (default — installs everything), `minimal`, `web`, `api`, and `cloud`.
- **Environment Diagnostics (`--doctor`)**: checks OS/arch, Go (>= 1.22), Python/pipx, Rust, `httpx` Go vs. Python conflict, `massdns` + `resolvers.txt`, `ulimit -n`, free disk space, HTTPS connectivity, and GitHub token status.
- **Self-Update (`--self-update`)**: updates `bugtools` directly from GitHub with `bash -n` syntax validation before replacing.
- **Official `Dockerfile`** with configurable `BUGTOOLS_PROFILE` (default: `full`).
- **Weekly scheduled CI** on `ubuntu-latest` and `macos-latest`.

## [2.4.0] - 2026-12-12
### Added
- Automatic sudo-less `massdns` source compilation fallback into `~/.local/bin/massdns`.
- `--init-keys` command to generate `chmod 600` API key configuration templates without overwriting existing files.

## [2.3.0] - 2026-12-12
### Added
- One-line installation via `curl -fsSL ... | bash`.
- `--keys` read-only audit of API key configurations.
- GitHub Actions CI (`ubuntu-latest` + `macos-latest`).

## [2.2.0] - 2026-12-12
### Added
- Automatic Linux/macOS runtime bootstrap (`Go >= 1.22` user-local, `Python3 + venv + pipx`, `Rust/Cargo` via `rustup`, C build tools).
- Automatic PATH configuration by default, `--reload`, and safe `source ./bugtools.sh` execution.
- GitHub visual banner and enhanced terminal ASCII banner.

## [2.1.0] - 2026-12-11
### Added
- Full cross-platform support: `apt`, `pacman`, `dnf`, `yum`, `apk`, `zypper`, `brew`, `amd64` & `arm64`, Bash 3.2 compatibility.

## [2.0.0] - 2026-12-11
### Added
- Initial public release of **BugTools** with 100+ open-source security tools, PDTM integration, dedicated Python venv + wrappers for Git CLI tools, `--check`, `--verify`, and `--update`.
