<p align="center">
  <img src="assets/readme_logo.jpg" alt="Zeridian — Authorized Reconnaissance Framework" width="380">
</p>

<h1 align="center">Zeridian</h1>

<p align="center">
  <strong>A phased Bash framework for authorized security reconnaissance.</strong><br>
  Built by <a href="https://github.com/ADITYA-CoDE101">ADITYA-CoDE101</a>
</p>

> [!IMPORTANT]
> **Only scan systems you own or have explicit permission to test.**
> `passive` and `quick` are the payload-free modes. `active` and `full` send
> attack payloads and should be used only when the target's rules of engagement
> allow them.

---

## What is Zeridian?

Zeridian is a modular reconnaissance framework that walks through a target's
attack surface in ordered phases — from subdomain discovery and HTTP probing to
URL collection, ports, TLS, WAF detection, and optional active testing (nuclei,
403 bypass, origin-IP unmasking, cloud buckets, screenshots).

Every run writes to a timestamped output directory, tracks phase completion so
interrupted runs can resume, and generates a structured `REPORT.md`.

### Capabilities at a glance

| Find assets | Map the attack surface | Assess and test |
|---|---|---|
| **Subdomain discovery** — enumerate and resolve hosts with passive and active DNS sources | **Live-host probing** — identify reachable HTTP/HTTPS services and collect URLs | **Vulnerability scanning** — run Nuclei templates against discovered services |
| **Historical URL discovery** — mine archives and crawl for URLs, parameters, JS, and API endpoints | **Port and TLS analysis** — detect open ports and inspect SSL/TLS configuration | **Secret detection** — find sensitive files, exposed credentials, and secrets in JavaScript |
| **Subdomain takeover checks** — identify domains that may point to unclaimed resources | **Directory and endpoint discovery** — brute-force paths and extract application routes | **Access-control testing** — probe 401/403 responses and attempt authorized bypass checks |
| **Technology fingerprinting** — identify CMS, frameworks, WAFs, and installed components | **Origin-IP unmasking** — look for infrastructure behind CDN or proxy protection | **Redirect and parameter checks** — test open redirects, CRLF, and LFI candidates |
| **Cloud asset discovery** — find public or listable S3, Azure, GCS, and other bucket candidates | **Screenshot capture** — collect browser screenshots and a target manifest | **Scope-aware execution** — enforce allow/deny lists and isolate payload-free and active modes |

Zeridian also provides **19 recon phases**, `passive`, `quick`, `active`, and
`full` safety modes, resume/checkpoint support, per-phase output files,
network-error tracking, and a generated `REPORT.md`.

---

## Requirements

- Linux with Bash
- Debian or Ubuntu for the automated installer (x86-64 or ARM64)
- Internet access to install packages and download Go-based tools
- `sudo` access for system packages

---

## Setup

Clone the repository and enter the project directory:

```bash
git clone https://github.com/ADITYA-CoDE101/Zeridian.git
cd Zeridian
chmod +x setup.sh recon.sh
./setup.sh
```

If you downloaded a ZIP instead, extract it and run the same commands from
the extracted Zeridian directory.

The installer:

- installs system prerequisites (`curl`, `git`, `jq`, `nmap`, `gobuster`, `ffuf`, `pipx`, …)
- installs a verified stable Go toolchain under `~/.local/opt`
- installs the core Go scanners: `amass`, `subfinder`, `dnsx`, `httpx`, `nuclei`
- installs `dirsearch` in an isolated `pipx` environment
- creates the `zrdn` command symlink (in the repo and in `~/.local/bin`)
- optionally adds a Zeridian launcher to the application menu and Desktop

You can answer the launcher prompt up front with `./setup.sh --desktop` or
`./setup.sh --no-desktop`. The installer does not scan a target.

After setup, open a new terminal if `zrdn` is not found. You can also make the
command available in the current terminal with:

```bash
export PATH="$HOME/.local/bin:$PATH"
zrdn --help
```

See [`Setup and operations`](docs/SETUP.md) for manual setup, troubleshooting,
and verification.

### Desktop launcher

If you choose yes during setup, a **Zeridian** icon appears in your application
menu and on the Desktop. It opens a terminal, shows usage and safety notes, and
prompts for:

1. target domain
2. mode (defaults to benign `quick`)
3. optional scope allow-list / deny-list files

Then it runs `zrdn` and waits before closing so results stay visible.

---

## Usage

Start with a benign mode:

```bash
zrdn example.com -m quick
```

Other common invocations:

```bash
zrdn example.com -m passive
zrdn example.com -m active --inscope scope.txt
zrdn example.com -m full --outscope block.txt
zrdn example.com --resume
zrdn example.com --resume ./recon-20261230-120000-example.com
zrdn --help
```

`zrdn` is a symlink to `recon.sh`, created by `setup.sh`. Both work:

```bash
./zrdn example.com -m quick
./recon.sh example.com -m quick
```

Before the first real run, verify that setup completed:

```bash
zrdn --help
./recon.sh example.com -m quick
```

Replace `example.com` only with a domain you own or are explicitly authorized
to test. The quick mode sends benign requests and does not run active payload
phases.

### Modes

| Mode | Phases | What it sends | Use when |
|---|---:|:---:|---|
| `passive` | 3 | benign requests only | strict RoE, first look |
| `quick` | 6 | benign requests only | default safe scan |
| `active` | 19 | **attack payloads** | active testing is authorized |
| `full` | 19 | active + WAF evasion scoring | full program authorization |

Phases in each mode:

| # | Phase | passive | quick | active | full |
|---|---|:--:|:--:|:--:|:--:|
| 1 | Subdomain enumeration | ✅ | ✅ | ✅ | ✅ |
| 2 | HTTP probing | — | ✅ | ✅ | ✅ |
| 3 | Subdomain takeover check | — | ✅ | ✅ | ✅ |
| 4 | URL discovery (wayback + crawl) | ✅ | — | ✅ | ✅ |
| 5 | Secret / sensitive file scan | — | — | ✅ | ✅ |
| 6 | Directory brute force | — | — | ✅ | ✅ |
| 7 | Port scanning | — | — | ✅ | ✅ |
| 8 | SSL/TLS analysis | — | ✅ | ✅ | ✅ |
| 9 | WAF detection | — | ✅ | ✅ | ✅ |
| 10 | CMS / tech fingerprinting | ✅ | ✅ | ✅ | ✅ |
| 11 | Nuclei vulnerability scan | — | — | ✅ | ✅ |
| 12 | JS secret extraction | — | — | ✅ | ✅ |
| 13 | Param fuzzing / LFI probe | — | — | ✅ | ✅ |
| 14 | JS endpoint analysis | — | — | ✅ | ✅ |
| 15 | Access-control bypass (401/403) | — | — | ✅ | ✅ |
| 16 | Origin IP unmasking | — | — | ✅ | ✅ |
| 17 | Open redirect / CRLF | — | — | ✅ | ✅ |
| 18 | Cloud storage enumeration | — | — | ✅ | ✅ |
| 19 | Screenshot capture | — | — | ✅ | ✅ |

> [!WARNING]
> `active` and `full` send attack payloads (nuclei templates, LFI/traversal
> probes, 403-bypass payloads, WAF evasion). Only `passive` and `quick` are
> payload-free.

### Options

| Flag | Argument | Default | Effect |
|---|---|---|---|
| `-o`, `--out` | path | `./recon-YYYYMMDD-HHMMSS-<target>` | Output directory |
| `-t`, `--threads` | int | `30` | Concurrency for parallel phases |
| `-m`, `--mode` | mode | `full` | Which phases run |
| `-r`, `--resume` | `[dir]` | off | Skip phases already completed |
| `--fresh` | — | off | Clear completion markers, then run |
| `--inscope` | file | none | Allow-list — fails closed |
| `--outscope` | file | none | Deny-list — beats the allow-list |
| `-h`, `--help` | — | — | Usage and mode table |

`<target>` can be a bare domain or a URL; scheme and path are stripped
automatically (`https://example.com/path` → `example.com`).

### Scope and safety

- `--inscope FILE` restricts all requests to listed targets and hosts. If the
  file cannot be read or the target does not match, the run fails closed.
- `--outscope FILE` removes matching targets and wins over the allow-list.
- Only `passive` and `quick` are payload-free. Choose `active` or `full` only
  when the program's rules of engagement permit active testing.

Scope files accept one entry per line. Domains cover the apex and its
subdomains, `*.example.com` is accepted, CIDR ranges cover IP addresses, and
`#` starts a comment:

```text
# scope.txt
example.com
192.0.2.0/24
*.api.example.com
```

```bash
zrdn example.com -m quick --inscope scope.txt
zrdn example.com -m active --inscope scope.txt --outscope exclude.txt
```

Exclusion entries always override inclusion entries. `--resume` without a
directory searches the current directory for the newest previous run of the
target. Run it from the directory that contains `recon-*` output folders, or
provide the exact folder with `--resume /path/to/recon-output`.

---

## Results

Each run writes to `recon-<timestamp>-<target>/` in the current directory
(the `recon-*` prefix is kept for compatibility):

```text
recon-YYYYMMDD-HHMMSS-example.com/
├── REPORT.md          # generated summary report
├── subdomains/        # raw, resolved, dnsx output
├── live/              # live hosts, URLs, IPs, tech summary
├── urls/              # all URLs, parameters, JS files, endpoints
├── dirs/              # directory brute-force results
├── ports/             # open ports, nmap, masscan
├── scan/              # SSL, WAF, headers, fingerprint, origin posture
├── vulns/             # nuclei, secrets, bypass, redirects, buckets…
├── creds/             # extracted emails and keys
├── screenshots/       # captured PNGs + target manifest
└── logs/              # recon.log, phase markers, network_errors.txt
```

`REPORT.md` summarises each phase's counts. A phase that ran and found nothing
shows `0`; a phase that never ran because of the selected mode shows `skipped`.
Network failures are recorded separately in `logs/network_errors.txt` so an
unreachable target is never mistaken for a clean result.

---

## Documentation

- [`Setup and operations`](docs/SETUP.md) — installation, verification, first run, manual setup
- [`Tool Inventory`](docs/TOOL_INVENTORY.md) — required and optional tools with install notes

The full technical guide (`RECON_DOCS.md`) and the `Reference/` and `Learn/`
knowledge-base notes are optional local extras and are not included in the
public repository.

---

## Credits

Built and maintained by **ADITYA-CoDE101** — <https://github.com/ADITYA-CoDE101>.

## License

Zeridian is distributed under the [Zeridian Free Use and Non-Commercial
License](LICENSE). Free personal, educational, research, and authorized
security-testing use is permitted. Commercial use or sale is prohibited
without separate written permission.
