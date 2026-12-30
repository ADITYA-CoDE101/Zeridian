# Tool Inventory

Zeridian is built around external recon tools. At startup it probes every
candidate binary (not just `command -v`) and records whether it is **installed
and working**, **missing**, or **rejected**. Required tools missing at startup
stop a run with installation hints; optional tools are skipped gracefully.

> **Scope:** this inventory lists the public tools Zeridian uses and how to
> install them. It does not contain any host-specific paths or scan data.

---

## Required tools

`setup.sh` installs these automatically on Debian/Ubuntu. You can also install
them manually.

| Tool | Used by | Source | Purpose |
|---|---|---|---|
| `amass` | Phase 1 | Go / upstream | Passive subdomain enumeration |
| `subfinder` | Phase 1 | Go (`projectdiscovery/subfinder`) | Passive subdomain enumeration |
| `dnsx` | Phase 1 | Go (`projectdiscovery/dnsx`) | DNS resolution and probing |
| `httpx` | Phase 2 | Go (`projectdiscovery/httpx`) | HTTP probing, status, titles, tech |
| `nuclei` | Phase 3, 11 | Go (`projectdiscovery/nuclei`) | Takeover and vulnerability templates |
| `nmap` | Phase 7 | Distro package | Port discovery and service detection |
| `gobuster` | Phase 6 | Distro package | Directory brute force (fallback) |
| `ffuf` | Phase 6 | Distro package | Directory/API brute force |
| `dirsearch` | Phase 6 | `pipx install dirsearch` | Directory brute force (fallback) |
| `dig` | utility | `dnsutils` package | DNS lookups |
| `curl` | utility | Distro package | HTTP requests |
| `jq` | utility | Distro package | JSON parsing in reports |

Manual install examples for the Go tools:

```bash
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

For `amass`, follow the upstream instructions for your platform. Make sure the
resulting binary actually runs — some distro packages ship a wrapper script that
prompts for a password and is rejected by Zeridian's capability probe.

---

## Optional tools

These are never required. If one is missing or fails its probe, the corresponding
phase skips or degrades and records that clearly in the output.

### Subdomain and URL discovery (Phases 1, 4)

| Tool | Install (example) |
|---|---|
| `assetfinder` | `go install github.com/tomnomnom/assetfinder@latest` |
| `gau` | `go install github.com/lc/gau/v2/cmd/gau@latest` |
| `waybackurls` | `go install github.com/tomnomnom/waybackurls@latest` |
| `waymore` | `pipx install waymore` |
| `katana` | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `gospider` | `go install github.com/jaeles-project/gospider@latest` |
| `hakrawler` | `go install github.com/hakluke/hakrawler@latest` |
| `shuffledns` | `go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest` |
| `alterx` | `go install github.com/projectdiscovery/alterx/cmd/alterx@latest` |
| `ksubdomain` | `sudo apt install libpcap-dev` then `go install github.com/boy-hack/ksubdomain/cmd/ksubdomain@latest` |
| `puredns` | `go install github.com/d3mondev/puredns/v2@latest` |
| `subscraper` | `go install github.com/m8r0wn/subscraper/v2/cmd/subscraper@latest` |
| `theHarvester` | `sudo apt install theharvester` |
| `recon-ng` | `sudo apt install recon-ng` |

> `ksubdomain` links against libpcap, so the `libpcap-dev` headers are needed at
> build time. Its Go main package lives under `cmd/ksubdomain`.

### Port scanning and TLS (Phases 7, 8)

| Tool | Install (example) |
|---|---|
| `naabu` | `go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest` |
| `masscan` | `sudo apt install masscan` |
| `sslscan` | `sudo apt install sslscan` |
| `testssl.sh` | `git clone https://github.com/drwetter/testssl.sh.git` and add the script to `PATH` |

### WAF and fingerprinting (Phases 9, 10)

| Tool | Install (example) |
|---|---|
| `wafw00f` | `pipx install wafw00f` |
| `whatweb` | `sudo apt install whatweb` |
| `nikto` | `sudo apt install nikto` |
| `gotestwaf` | Go: `github.com/wallarm/gotestwaf` (used in `full` only) |
| `waf-bypass` | `pipx install waf-bypass` (used in `full` only) |

### Secrets and JavaScript analysis (Phases 12, 14)

| Tool | Install (example) |
|---|---|
| `gitleaks` | `go install github.com/zricethezav/gitleaks/v8@latest` |
| `trufflehog` | Install from upstream GitHub releases (its `go.mod` uses replace directives) |
| `linkfinder` | Clone [GerbenJavado/LinkFinder](https://github.com/GerbenJavado/LinkFinder) and wrap `linkfinder.py` |
| `secretfinder` | Clone [m4ll0k/SecretFinder](https://github.com/m4ll0k/SecretFinder) and wrap `SecretFinder.py` |

LinkFinder and SecretFinder are cloned Python scripts, not pip packages. Put
their dependencies (`jsbeautifier`, `requests`, `requests_file`, `lxml`, `tld`,
`beautifulsoup4`) in one shared virtual environment and expose small wrapper
scripts on `PATH`.

### Access control, origin and redirects (Phases 15, 16, 17)

| Tool | Install (example) |
|---|---|
| `nomore403` | `go install github.com/devploit/nomore403@latest` |
| `hakoriginfinder` | `go install github.com/hakluke/hakoriginfinder@latest` |
| `cf-hero` | Install from upstream (`cf-hero`) |
| `oralyzer` | `pipx install oralyzer` |

### Cloud storage and screenshots (Phases 18, 19)

| Tool | Install (example) |
|---|---|
| `cloud_enum` | `pipx install cloud_enum` |
| `s3scanner` | `go install github.com/sa7mon/s3scanner@latest` (module path is lowercase) |
| `gowitness` | Go: `github.com/senchalabs/gowitness` (v2 and v3 are supported) |

---

## How tool detection works

Zeridian does not trust a binary's name. For each candidate it:

1. Resolves it from known locations (`GOBIN`, `~/.local/bin`, `PATH`, common
   system paths), preferring the Go-installed binary where distro packages
   collide — for example, Debian's `/usr/bin/httpx` is a Python HTTP client, not
   ProjectDiscovery's `httpx`.
2. Skips shell wrappers that invoke `sudo` and would hang waiting for a password.
3. Runs the binary with a small probe flag and checks that the output contains an
   expected marker and none of the failure signatures (`Traceback`, `No such
   option`, `ModuleNotFoundError`, `command not found`, …).
4. Ignores exit status during probes: some tools (e.g. `masscan`) print a valid
   version banner and still exit non-zero.

If a tool is found but fails its probe, it is reported as rejected rather than
silently treated as working.

---

## Install notes

- `go install` outside a module needs an explicit version suffix, e.g.
  `@latest`.
- `pipx` is preferred over system `pip` for Python tools; `dirsearch`,
  `waymore`, `cloud_enum`, `oralyzer`, `waf-bypass` and `wafw00f` each get an
  isolated environment.
- Optional tools never fail a run. Missing optional tools are listed at startup
  and their phases are marked as skipped.
- See [`Setup and operations`](SETUP.md) for installation and troubleshooting.
