# Optional Add-on: Shared Private VPS Hub (`addons/remote-vps/`)

By default, Sonar runs locally on one computer. That is the simplest setup when you only work on one laptop or workstation.

Use this optional add-on when you want **one shared Sonar memory across multiple machines** — for example, your MacBook plus one or more Linux servers — without any cloud service and without opening any TCP port for Sonar.

---

## How It Works (In Plain English)

```text
  Laptop / MacBook (Claude, Codex, Antigravity, Grok)
        │  MCP stdio
        ▼
  addons/remote-vps/remote-client.py   (stays alive across Wi-Fi / VPN switches)
        │  local Unix socket (~/.local/state/sonar/mcp.sock)
        ▼
  addons/remote-vps/remote-tunnel.py   (SSH Unix-socket tunnel + automatic reconnect)
        │  SSH over WireGuard (primary) or public SSH (fallback)
        ▼
  Private Linux VPS (/run/sonar/mcp.sock)
        ├── sonar.service              (PrivateNetwork=yes, single SQLite writer)
        ├── sonar-reindex.timer        (periodic atomic index updates)
        └── sonar-watchdog.timer       (restarts sonar.service if unhealthy)
```

1. **One canonical brain on your own Linux VPS:** `sonar.service` owns `memory.db`, the offline ONNX models, and the derived search index. It still runs with `PrivateNetwork=yes` — zero outbound cloud calls, zero exposed TCP ports.
2. **Self-healing SSH Unix-socket tunnel on your laptop (`remote-tunnel.py`):** Forwards `/run/sonar/mcp.sock` on your VPS to `~/.local/state/sonar/mcp.sock` on your Mac or Linux laptop. On macOS, it listens to `route -n monitor` and probes `/health` every 15 seconds, automatically failing over between ordered SSH targets (for example WireGuard first, public SSH second).
3. **Resilient MCP client (`remote-client.py`):** Replaces `server/client.py` on client machines. If your laptop wakes from sleep or switches Wi-Fi/VPN mid-session, `remote-client.py` retries read-only requests while the tunnel reconnects instead of crashing your agent's MCP connection.
4. **Server watchdog (`sonar-watchdog.py`):** Runs every 2 minutes via `systemd` timer on the VPS, verifies `/health`, cleans up detached `sonar-mcp` orphans whose SSH session died, and restarts `sonar.service` if two consecutive health checks fail.

---

## Step 1 — Set Up the Central Linux VPS

1. Create dedicated non-root accounts (`sonar` for the daemon and `sonar-client` in group `sonar` for SSH tunnel access), clone the repository to `/opt/sonar`, lock ownership to **`root:root` (`0755`) BEFORE running the installer as `root`**, and keep runtime data in `/var/lib/sonar` owned by `sonar:sonar` (`0700`):
   ```bash
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin sonar
   sudo useradd --create-home --groups sonar --shell /usr/sbin/nologin sonar-client
   sudo chown -R root:root /opt/sonar
   sudo chmod -R a+rX,go-w /opt/sonar
   sudo SONAR_DATA_DIR=/var/lib/sonar SONAR_CONFIG_DIR=/etc/sonar SONAR_BIN_DIR=/usr/local/bin /opt/sonar/scripts/install.sh
   sudo chown -R root:root /opt/sonar
   sudo chmod -R a+rX,go-w /opt/sonar
   sudo chown -R sonar:sonar /var/lib/sonar
   sudo chmod 700 /var/lib/sonar
   ```
2. Grant the `sonar` daemon group read-only access to `/etc/sonar`, `/etc/sonar/config.json`, and `/etc/sonar/policy.json` (**owned by `root:sonar`**, directory `0750`, files `0640` — writable only by `root`; `sonar-watchdog.py` refuses configs that are symlinked, non-root-owned, or group/world-writable). Set `"socket": "/run/sonar/mcp.sock"` and `"socketMode": 432` (`0660`) so `sonar-client` can reach the socket:
   ```bash
   sudo chown root:sonar /etc/sonar /etc/sonar/config.json /etc/sonar/policy.json
   sudo chmod 0750 /etc/sonar
   sudo chmod 0640 /etc/sonar/config.json /etc/sonar/policy.json
   ```
3. Harden the dedicated `sonar-client` SSH account in `/etc/ssh/sshd_config` so a compromised tunnel key cannot open TCP tunnels, X11, agent forwarding, or an interactive shell:
   ```sshdconfig
   Match User sonar-client
       AllowTcpForwarding no
       AllowStreamLocalForwarding local
       PermitTTY no
       X11Forwarding no
       AllowAgentForwarding no
       # If you do NOT use the one-shot SSH fallback, also disable remote commands:
       # ForceCommand /usr/sbin/nologin
   ```
4. Install the systemd units from `deploy/`:
   - `deploy/sonar.service.example` → `/etc/systemd/system/sonar.service`
   - `deploy/sonar-reindex.service.example` + `.timer.example` → `/etc/systemd/system/`
5. *(Optional, recommended)* Install the watchdog from `addons/remote-vps/`:
   ```bash
   sudo cp addons/remote-vps/sonar-watchdog.service.example /etc/systemd/system/sonar-watchdog.service
   sudo cp addons/remote-vps/sonar-watchdog.timer.example /etc/systemd/system/sonar-watchdog.timer
   sudo systemctl daemon-reload
   sudo systemctl enable --now sonar.service sonar-reindex.timer sonar-watchdog.timer
   ```
6. Verify on the VPS:
   ```bash
   python3 -I /opt/sonar/addons/remote-vps/sonar-watchdog.py --check-only
   ```
   Set `"freshness": { "scheduledIndexing": true }` in `/etc/sonar/config.json`, because `sonar-reindex.timer` rebuilds the index on this host; a stopped timer then counts as a stale index.

   The watchdog also reads `status.freshness` from `/health`. When the index turns stale (failing or stopped index build) it reports the reason once, and once more when the index is current again; while it is stale it sends one reminder per 24 hours. Without a notify command the message goes to the journal only (and is repeated there up to 3 times). A stale reading that sends no notification (a single reading that the next run does not confirm, or a reading while the watchdog waits for the next attempt) is written to the journal with its reason codes and the freshness summary, so a short stale period can be traced in the journal of `sonar-watchdog.service`. The journal gets this line for the first stale reading and then for every 15th one, one line when the readings are good again before the stale state was confirmed, and one line when the state file is missing or unreadable. To receive these messages elsewhere, create `/etc/sonar/watchdog.json` (owned by `root`, mode `0600` or `0640`, not a symlink):
   ```json
   { "notify_cmd": ["/usr/local/bin/your-notify-script", "RECIPIENT", "{file}"] }
   ```
   `{file}` is replaced by the path of a text file that holds the message. The command runs without a shell, with a 30 second limit. Its executable must be an absolute path without symlinks to a regular file; the file and every directory above it must be owned by `root` and must not be group- or world-writable (for example `/usr/local/bin`), otherwise the watchdog refuses to run it. The message carries the freshness summary that the service reports (reason, counts, error code) with control characters removed. At most 6 state-change messages are sent per 24 hours. State lives in `/var/lib/sonar-watchdog/state.json` (fallback `/run/sonar-watchdog/state.json` when the disk is full); both directories come from `StateDirectory=` and `RuntimeDirectory=` in the unit example. To run only the freshness check (no restart, no orphan cleanup; it still updates the state and sends due messages):
   ```bash
   python3 -I /opt/sonar/addons/remote-vps/sonar-watchdog.py --freshness-only
   ```

---

## Step 2 — Connect Your Mac or Linux Workstation

1. Copy the client configuration example with strict permissions (`0600` — both scripts fail closed if `client.json` is group/world-writable or a symlink):
   ```bash
   mkdir -p ~/.config/sonar ~/.local/state/sonar
   chmod 700 ~/.config/sonar ~/.local/state/sonar
   install -m 0600 addons/remote-vps/client.example.json ~/.config/sonar/client.json
   ```
2. Edit `~/.config/sonar/client.json`:
   - Replace `sonar-client@203.0.113.10` (and optional WireGuard target `10.0.0.1`) with your own SSH user and server hostname/IP.
   - Ensure key-based non-interactive SSH login works (`BatchMode=yes`, e.g. `~/.ssh/id_ed25519` with `ssh-agent`).
   - Remove the `wireguard` entry if you only use a single SSH target.
3. Point your MCP client wrapper (`~/.local/bin/sonar-mcp`) at `addons/remote-vps/remote-client.py`:
   ```bash
   #!/usr/bin/env bash
   exec python3 -I /path/to/sonar-memory/addons/remote-vps/remote-client.py "$@"
   ```
4. Start the persistent tunnel supervisor:
   - **macOS (`launchd`):** Copy `addons/remote-vps/local.sonar.tunnel.plist.example` to `~/Library/LaunchAgents/local.sonar.tunnel.plist`, update the paths, and load it:
     ```bash
     launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/local.sonar.tunnel.plist
     ```
   - **Linux (`systemd --user`):** Copy `addons/remote-vps/sonar-tunnel.service.example` to `~/.config/systemd/user/sonar-tunnel.service`, update the path, and enable it:
     ```bash
     systemctl --user daemon-reload
     systemctl --user enable --now sonar-tunnel.service
     ```

---

## Step 3 — Verify

Check tunnel health and live status:

```bash
cat ~/.local/state/sonar/tunnel-status.json
~/.local/bin/sonar-mcp memory_stats '{}'
```

You should see `"ok": true` in `tunnel-status.json` and your VPS index stats returned over the forwarded socket.

---

## Read-only access for one client

The first socket serves all tools. A client that only reads, such as a dashboard on another server, can use an optional second socket instead. It serves only the tools with `readOnlyHint: true` and `GET /health`. The steps continue Step 1 on the VPS.

1. Create an SSH account for this client. Add its key only in step 4, because that step limits what the key opens. Do **not** add the account to the group `sonar`: that group opens the first socket. The chroot folder and all folders above it belong to `root` with mode `0755`. Mode `2750` gives the socket the group of the account:
   ```bash
   sudo useradd --create-home --user-group --shell /usr/sbin/nologin sonar-reader
   sudo install -d -o root -g root -m 0755 /srv/sonar-reader
   sudo install -d -o sonar -g sonar-reader -m 2750 /srv/sonar-reader/read
   ```
2. Add two keys to `/etc/sonar/config.json`: `"readOnlySocket": "/srv/sonar-reader/read/mcp.sock"` and `"readOnlySocketMode": 432`. The mode is a JSON integer from 0 to 511: `432` is `0660`, the default `384` is `0600`.
3. Run `sudo systemctl edit sonar.service`, add `ReadWritePaths=-/srv/sonar-reader/read` under `[Service]`, and restart the service. Keep the `-`: without it, a missing folder stops the whole service.
4. Restrict the account with this block at the end of `/etc/ssh/sshd_config`. Check the file with `sudo sshd -t`, reload `sshd`, and only then add the key of the client. `PermitOpen` does not limit Unix sockets, but the chroot does:
   ```sshdconfig
   Match User sonar-reader
       ChrootDirectory /srv/sonar-reader
       AllowStreamLocalForwarding local
       AllowTcpForwarding no
       AllowAgentForwarding no
       X11Forwarding no
       PermitTunnel no
       PermitTTY no
       ForceCommand /usr/sbin/nologin
   ```
5. On the client, forward the path inside the chroot: `ssh -N -o ExitOnForwardFailure=yes -L /path/on/client/mcp.sock:/read/mcp.sock sonar-reader@203.0.113.10`.
6. On the client, check which socket answers: `curl --unix-socket /path/on/client/mcp.sock http://localhost/rpc -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`. The second one names no writing tool. Use only `tools/list` for this check, because a wrong call can write on the first socket.

A wrong value stops the start. If the second socket cannot open or fails later, the service logs one line and the first socket runs on. Fixed limits protect the first socket: 32 connections, one answer per connection, 64 KiB per body, 10 seconds to send a request, 60 seconds to get the answer, 8 requests at a time. Above a limit the client gets an HTTP error or a closed connection. Both sockets share one search worker.

> **Warning:** The key of this client opens all entries of all namespaces, also entries that are only marked as deleted. Give it only to a client that may read all of them. `memory_purge` removes an entry for good.

---

## Security & Limits

- **No exposed TCP ports:** Sonar never binds a network port. Socket paths must be absolute Unix paths (rejecting numeric ports, relative paths, `..`, and `:`). SSH runs with `StreamLocalBindUnlink=yes`, `StreamLocalBindMask=0177`, `ExitOnForwardFailure=yes`, `ForwardAgent=no`, `ForwardX11=no`, `PermitLocalCommand=no`, and `BatchMode=yes`.
- **Strict input validation & fail-closed config:** `remote-tunnel.py` and `remote-client.py` refuse symlinked or group/world-writable `client.json` files, validate `sshDest` and `remoteBin`, allow only a minimal set of non-code-executing SSH flags (`-i`, `-p`, `-J`, `-l`, `-4`, `-6` — custom `-F` config files are rejected), and pass `--` before the SSH destination. `sonar-watchdog.py` enforces `lstat`/`O_NOFOLLOW` root-ownership and `0640`/`0600` mode checks on `/etc/sonar/config.json`, validates `--service`, `--socket`, `--orphan-user`, and `--orphan-pattern` strictly, refuses to signal UID `0` (root), and re-verifies `/proc/<pid>` UID, `ppid == 1`, `tty_nr == 0`, executable path, and `cmdline` via `pidfd` before sending `SIGTERM` to detached MCP orphans.
- **Least-privilege state files & safe file ops:** `~/.local/state/sonar` is verified to be a non-symlink, user-owned, non-world-writable directory (`0700`); `tunnel-status.json` is written atomically via `NamedTemporaryFile` (`0600`); `tunnel.log` opens with `O_NOFOLLOW`; `unlink_socket()` refuses to unlink non-socket files.
- **Bounded responses & idempotency:** `/health` reads are capped at 64 KiB, RPC responses at 16 MiB, and non-read-only write calls are never replayed across multiple SSH fallback targets.
- **Clean printed text:** Error and status text from the service, from SSH and from the status file passes a filter before it reaches a terminal, a hook line, a log or a notification. Filtered: the status and error lines of `sonar-check` (plain and `--hook` mode), the error messages of `client.py` and `remote-client.py` (CLI errors and JSON-RPC error replies), the log lines of `remote-tunnel.py`, the journal lines and notifications of `sonar-watchdog.py`, and the text fields of the freshness status (`core/build-status.mjs`). The filter removes CSI escape sequences (`ESC [ ...`) and replaces these characters with a space: the Unicode categories control, format (zero-width and bidirectional marks), surrogate, private use, and line and paragraph separator, plus other invisible characters (variation selectors, fillers, noncharacters, the tag block). Most helpers then collapse runs of whitespace, and every helper caps the length. A soft hyphen or an emoji joiner inside a word therefore becomes a space; other visible text is not changed, and the rest of a sequence that does not start with `ESC [` stays as plain text. Not filtered: successful tool results, which `client.py`, `remote-client.py` and `sonar` print as JSON exactly as the service returned them. `sonar-check --json` keeps every value and prints such characters as `\uXXXX` escape sequences.
- **Single source of truth:** `remote-client.py` never creates a silent local fallback database when offline; instead, it returns a clean JSON-RPC `-32000` error while keeping the MCP stdio process alive for instant recovery once connectivity returns.
- **Platform notes:** Immediate route-change detection (`route -n monitor` + `scutil`) runs on macOS. On Linux clients, `remote-tunnel.py` relies on SSH keepalives (`ServerAliveInterval=10`) and 15-second `/health` probes.
