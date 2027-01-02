# Setup and operations

## Automated setup (Debian/Ubuntu)

Clone or enter the project directory:

```bash
git clone https://github.com/ADITYA-CoDE101/Zeridian.git
cd Zeridian
chmod +x setup.sh recon.sh
./setup.sh
```

For a ZIP download, extract it and run `./setup.sh` from the extracted project
directory instead.

`setup.sh` installs the framework's required tools and their prerequisites:

- System packages: Bash support tools, `curl`, `git`, `jq`, `dig`, `nmap`,
  `gobuster`, `ffuf`, Python, `pipx`, and libpcap build headers.
- The latest stable Go distribution from `go.dev`, verified against the
  SHA-256 digest published in Go's download metadata.
- Go tools: Amass, Subfinder, dnsx, ProjectDiscovery httpx, and Nuclei.
- `dirsearch` through `pipx`, isolated from system Python.

The Go distribution and command-line tools are installed under your home
directory. System packages use `apt`; the script requests `sudo -A` when it is
not already running as root. The installer supports `amd64` and `arm64`.

The installer also asks whether to add a Zeridian launcher to the application
menu and Desktop; pass `--desktop` or `--no-desktop` to answer up front. The
launcher opens a terminal, prompts for a target, mode (defaulting to benign
`quick`) and optional scope files, then runs `zrdn`. It writes
`~/.local/share/applications/zeridian.desktop` and copies the entry to your
Desktop directory.

The installer downloads and installs software but does not scan a target.
Review upstream projects and their terms before installing or using them.

The installer creates `~/.local/bin/zrdn` and updates existing `.profile`,
`.bashrc`, or `.zshrc` files when possible. Open a new terminal after setup.
For the current terminal, run:

```bash
export PATH="$HOME/.local/bin:$PATH"
zrdn --help
```

## Verify the setup

```bash
./zrdn --help
./recon.sh example.com -m quick
```

The first command checks that Zeridian starts and prints its usage. The second
is optional and performs a benign quick-mode run; replace `example.com` only
with a target you own or are explicitly authorized to test.
Zeridian probes detected tools at startup, so an installed command that is the
wrong program or does not work may still be reported unavailable.

If `zrdn` is not found, use `./recon.sh` directly or add `~/.local/bin` to
your shell's `PATH` as shown above.

## Manual setup

If you do not want to run the installer, install these tools yourself and make
them available on `PATH`:

```text
bash, curl, dig, ffuf, git, Go, gobuster, jq, dirsearch,
nmap, amass, subfinder, dnsx, httpx (ProjectDiscovery), nuclei
```

For the Go-based tools, use the upstream installation instructions. See
[`Tool Inventory`](TOOL_INVENTORY.md) for the list of tools, install examples,
and capability-probe notes.

## Modes and authorization

| Mode | Use |
| --- | --- |
| `passive` | Passive enumeration and fingerprinting |
| `quick` | Benign requests, probing, and basic service checks |
| `active` | Active vulnerability and bypass checks; sends payloads |
| `full` | Active checks plus additional WAF testing; sends payloads |

Use `passive` or `quick` when active testing is not explicitly authorized.
`active` and `full` can generate traffic that may affect a target. Follow the
target's scope and rules of engagement; consider supplying `--inscope` and
`--outscope` files.

## Troubleshooting

- **`zrdn: command not found`:** open a new terminal, or run
  `export PATH="$HOME/.local/bin:$PATH"`; `./recon.sh --help` works without
  changing `PATH`.
- **`apt-get` or sudo fails:** install the listed system packages manually, or
  configure an approved `sudo -A` askpass helper.
- **Go download fails:** check internet access to `go.dev`; the installer
  verifies the downloaded archive before extracting it.
- **Go tool build fails:** check the output for the upstream module's minimum Go
  version or platform requirements, then consult that tool's upstream
  installation docs.
- **Tool is unavailable at run time:** check its version/help command and
  confirm it is on `PATH`. Zeridian's startup probes require the expected tool, not
  merely a command with the same name.
- **Need phase details or output layout:** run `./zrdn --help`, or inspect the
  files written under the run's `logs/` and `scan/` directories.
