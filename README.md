# server-bootstrap

[中文使用指南](README.zh-CN.md) · [Daily inspection skill](.agents/skills/daily-inspection/SKILL.md)

Reusable Ansible roles for bootstrapping Linux servers. Roles manage **Prometheus node_exporter**, **Docker Engine**, **Nginx**, and optional **Vector**, **Fail2Ban**, and **auditd**.

## Inspection CLI

Run `./bootstrap hosts` to preview the inventory, then `./bootstrap check --issues`
to run both read-only checks. Use `health` or `security` for one kind. Select
`--host 192.0.2.10 -u ubuntu` or `-i inventory/hosts.ini --group servers`.
The CLI accepts a trusted private policy via `-e @../server-config/baseline.yml`.
See the [baseline example](README.zh-CN.md#baseline) for the optional
`security_baseline` keys. Approved groups and wildcard ports are allowlists,
required units supplement default checks, and AWS rules remain unverified.

`./bootstrap report` lists the latest paths per kind. `./bootstrap diff --issues`
compares the two most recent runs per kind, including persistent findings.
Both offline commands support `--kind security`, `--report-dir PATH` and `--json`.
Use separate history roots for different inventories. The CLI expects timestamped
reports. Use Ansible directly for console-only or flat directory output.

## Requirements

- Ansible installed on the control machine
- SSH access with sudo/become privileges on the target hosts
- Linux x86_64 (amd64) or aarch64 (arm64) hosts using systemd
- Outbound HTTPS access to GitHub Releases on target hosts

## Users and SSH public keys

Use `--tags users,ssh_keys` for account setup or either tag independently. Both roles are opt-in and their lists default to empty. Only key management needs the `ansible.posix` collection on the controller and `ssh-keygen` on the target.

```bash
ansible-galaxy collection install -r requirements.yml
```

Store host-specific variables outside this public repository, for example in `../server-config/access.yml`. Supply a single OpenSSH public key per item. Keep private keys on the controller.

```yaml
managed_users:
  - name: ckb
    shell: /bin/bash
    # groups: [sudo]  # optional, only for trusted administrators
managed_ssh_keys:
  - user: ckb
    key: "{{ lookup('file', '/opt/ops/keys/ckb.pub') }}"
    state: present
```

In this example, Ansible connects as `ubuntu` to create `ckb` and install its public key. Preview first. Remove `--check` to apply. If the account is new, check mode validates its public key and defers the file update until the real run.

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags users,ssh_keys \
  -e @../server-config/access.yml --check
```

The users role creates home directories and appends requested groups, which must already exist. It leaves passwords and unspecified shells, group memberships and accounts alone. It does not configure passwordless sudo. Both roles reject root, nobody and existing UIDs below 1000.

To rotate a key, add the new one first and verify a fresh login. In a separate run from another administrator account, use `--tags ssh_keys` with the old public key and `state: absent`. Removing keys from the current connection account is blocked. Unlisted keys stay in place. Adding an existing fingerprint preserves its restrictions. Use standard home directories and regular authorized_keys files. Review unreadable or invalid key files before proceeding.

## Automatic inspection reports

Run either check or both. No output arguments are required.

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags security_check,health_check
ls -l reports/latest/
```

The controller creates a timestamped directory next to `site.yml` for each run and prints the absolute file paths. The timestamp uses controller time with microseconds. Both checks share one directory. A single check saves only its own pair. The `latest` symlink points to the newest saved run, so a health-only run does not show stale security results.

```text
reports/
├── 2026-12-15_06-30-00_123456/
│   ├── health.html
│   ├── health.json
│   ├── security.html
│   └── security.json
└── latest -> 2026-12-15_06-30-00_123456/
```

- Set `-e "report_dir=$PWD/private-reports"` to relocate the shared history directory.
- For compatibility, non-empty `security_check_report_dir` and `health_check_report_dir` take precedence for their respective checks. Each writes directly to the specified directory, replacing same-named files without creating a timestamp or updating `latest`.
- Use `-e report_save=false` for console output only. Ansible `--check` also skips file writes. Neither updates `latest`.

Timestamped directories use mode `0700` and files use `0600`. Keep reports private and manage retention on the controller. The default `reports/` path is ignored by Git. Save custom directories outside the repository or ignore them too.

### Color and detail levels

The console and self-contained HTML use the same risk ordering. Open `reports/latest/security.html` or `reports/latest/health.html` locally. Search by host or IP, filter issues, expand passed checks or SSH fingerprints, and switch themes. Counts follow the visible rows. The default view expands issues first.

| Mode | Console and HTML |
| --- | --- |
| `summary` (default) | Combine identical SSH settings, show differing contexts together and summarize passing file permissions. Keep failing files separate. |
| `issues` | Show HIGH, WARN and UNKNOWN only. |
| `full` | Keep each original check and SSH context separate. |

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags security_check -e security_report_mode=issues
ansible-playbook -i inventory/hosts.ini site.yml --tags health_check,security_check -e report_mode=full
```

`report_mode` applies to both checks. Override either with `security_report_mode` or `health_report_mode`. The controller uses Ansible's terminal color settings. Icons and text labels remain when ANSI colors are disabled.

| Label | Interpretation |
| --- | --- |
| 🔴 HIGH | Priority reviews such as unexpected accepted logins, UID 0 anomalies, privileged containers or OOM events |
| 🟡 WARN | Other REVIEW items requiring operator judgment |
| ⚪ UNKNOWN | Missing evidence or an unconfigured policy |
| 🔵 INFO | Passing SSH activity counters |
| 🟢 PASS | Other passing checks |

Display levels help prioritize investigation. The JSON keeps all original `report` and `summary` entries and adds a `severity` map keyed by original check name. Strict mode still evaluates every original REVIEW or UNKNOWN. Review reports privately, including issues-only HTML and full fingerprint details.

## Read-only host health checks

Run one snapshot with no application installation or configuration changes. An untagged play skips the checks.

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags health_check
```

For a fleet, use `-i inventory/hosts.ini` and optionally `--limit GROUP`. Use `health_check_strict=true` to fail after reporting REVIEW or UNKNOWN. Use `--tags health_check,security_check` for additional SSH, firewall and cached security update checks.

Example overrides for a host with a separate data mount, Docker, Nginx and a local certificate:

```yaml
health_check_mounts: ['/', '/data']
health_check_services: [nginx.service, vector.service, docker.service]
health_check_docker: true  # auto, true or false
health_check_nginx: true   # runs nginx -t under nginx_prefix
health_check_certificates: [/etc/letsencrypt/live/example.org/fullchain.pem]
health_check_cert_days: 30
health_check_cpu_percent: 90
health_check_memory_percent: 90
health_check_swap_percent: 80
health_check_disk_percent: 85
health_check_inode_percent: 85
```

Only the root mount is checked by default. Service names, Nginx testing and certificate files are opt-in. Certificate checks evaluate the first local certificate's expiry only. They do not verify the endpoint, chain or hostname.

## Read-only security checks (Ubuntu and Debian)

Use `--tags security_check` to run only the checks. A normal bootstrap skips them. The role requires sudo and makes no configuration changes, installs no packages and restarts no services.

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags security_check
ansible-playbook -i inventory/hosts.ini site.yml --tags security_check
```

Each host reports `PASS`, `REVIEW` (policy mismatch) or `UNKNOWN` (insufficient information). Add `-e security_check_strict=true` to fail after printing the report if any item needs review or is unknown.

| Check | Expected result |
| --- | --- |
| Direct root SSH login | `PermitRootLogin no`. Both `prohibit-password` and `without-password` still permit keys. |
| SSH authentication | `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitEmptyPasswords no`, `PubkeyAuthentication yes` for the login user and `StrictModes yes` |
| Local firewall | UFW reports active. Review external firewalls, nftables or other controls separately. |
| Monitoring | auditd and Fail2Ban services are active. Review audit rules and enabled jails separately. |
| Automatic upgrades | apt-daily-upgrade.timer is active and APT periodic unattended upgrades are configured. Check update logs separately for successful installation. |

The role reads on-disk OpenSSH settings with `sshd -T` and evaluates `Match` rules for root and the SSH user with `-C`. It uses the current SSH connection when available. Override the account and client source IP with `-e security_check_user=ckb -e security_check_client_ip=192.0.2.5`. Without a source IP, the report flags missing context and uses 192.0.2.1 for a sample. The host field uses the client IP. Other users, DNS names, addresses, daemon flags and pending reloads can produce different results.

Review keyboard-interactive authentication carefully if you use MFA. Before changing SSH policy, confirm that a separate non-root key login with sudo works and keep a recovery session open.

### SSH login history and reboot diagnostics

Run both reports from the controller with an optional private policy file:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags health_check,security_check \
  -e @../server-config/ssh-policy.yml
```

Example private variables (replace the documentation address and use a verified key):

```yaml
security_ssh_allowed_ips: ['192.0.2.10', '2001:db8:1234::/48']
security_ssh_allowed_fingerprints: []
security_ssh_reset_threshold: 100
```

Verify each fingerprint independently with `ssh-keygen -lf /path/to/admin.pub` and put the full `SHA256:...` value in the list. For different policies per host, keep the variables in private inventory host_vars or group_vars. Never copy a source IP or key into an allowlist solely because a login succeeded.

- **security_check** summarizes accepted SSH logins over the last 24 hours by source IP, user, method and fingerprint. Both lists default to empty. Each configured list must match. The lists are independent across all users on that host. Unlisted sources, mismatched or missing required fingerprints and non-publickey logins trigger REVIEW. Public-key logins without either policy are UNKNOWN. Strict mode fails on UNKNOWN too.
- The SSH query reads up to 10,000 recent journal records for sshd, sshd-session and sshd-auth. Missing records, truncation and unparsed entries produce UNKNOWN coverage. Retention and log levels can limit visibility. Connection resets have a separate count and are never attributed to a nearby login. The sshd jail's current and total ban counters come from Fail2Ban and use its own accounting period.
- **health_check** groups up to 100 recent error-level journal messages. A sample consisting only of SSH peer resets below the threshold passes with the count shown. Other errors, truncation or reaching the threshold trigger REVIEW. The reboot marker includes the running kernel and distinct requesting packages when available. A requested reboot still requires an operator decision.

The checks do not enforce an allowlist, ban addresses or reboot hosts. Keep console output and reports private. They can contain usernames, source addresses and public-key fingerprints. Raw journal messages and banned IP lists stay on the host.

### Extended checks and multi-host reports

| Area | What to review |
| --- | --- |
| Accounts | Local UID 0 accounts, empty password status and listed members of the sudo and docker groups. Confirm membership against your own policy. Group listings omit primary membership and direct sudoers grants. |
| Permissions | File type, root ownership and mode of passwd, group, shadow, gshadow, sudoers and sshd_config. Group-readable shadow files must belong to root or shadow. |
| TCP listeners | Wildcard IPv4 and IPv6 listeners on `security_check_ports` (2375, 3306, 5432, 6379, 8220, 9090, 9200 and 27017). Check firewall and cloud rules separately. Specific interface bindings are outside this check. |
| Docker | Running containers on the local Docker socket. Review privileged mode, host networking, root or default users, Docker socket and selected sensitive host mounts, wildcard port publishing and unlimited json-file logs. Findings show short container IDs. Set `security_check_docker=false` on hosts without Docker to skip container inspection. |
| Updates | Upgrade candidates labelled `-security` in cached APT metadata and the reboot-required marker. Stale indexes and superseding updates can hide pending fixes. The role does not refresh indexes. |

Open `reports/latest/security.html` for per-host totals and findings or process `security.json` keyed by inventory hostname. With the default linear strategy, they are written before strict-mode enforcement if at least one host completes collection. Hosts without results are marked unavailable. An entirely unreachable inventory cannot produce a fresh report.

## Optional security hardening

Run `--tags security_hardening` on Ubuntu or Debian with systemd. Each switch defaults to false. Omitted switches leave previous settings in place. Use one host at a time for SSH changes.

| Set to true | Effect |
| --- | --- |
| `security_disable_root_login` | Set `PermitRootLogin no` for SSH. The local root account remains available. |
| `security_disable_password_login` | Disable password, keyboard-interactive and empty-password SSH authentication. Review MFA dependencies first. |
| `security_enforce_ssh_limits` | Set MaxAuthTries to 3 and LoginGraceTime to 60 seconds. |
| `security_fix_file_permissions` | Restore root ownership and standard groups on passwd, group, shadow and gshadow. Remove excess permissions without adding read bits. |
| `security_enable_auto_updates` | Install unattended-upgrades and enable daily APT timers. Existing origin and reboot policies apply. |

Keep a recovery console and an existing session open. Use a non-root SSH account with a trusted host key, working public-key login and non-interactive sudo. The controller must reach the same host via OpenSSH without Ansible-specific proxy arguments. Use an SSH agent, SSH config or inventory key file. The server must include `/etc/ssh/sshd_config.d/*.conf` and have an active `ssh.service`.

Preview, apply and verify separately. Replace the example IP and account.

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags security_hardening \
  -e security_disable_root_login=true -e security_disable_password_login=true --check --diff

ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags security_hardening \
  -e security_disable_root_login=true -e security_disable_password_login=true

ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags security_check
```

SSH preview performs a fresh login and sudo check. Applying a change backs up the selected `00-server-bootstrap-*.conf` snippets under `/var/backups/server-bootstrap-ssh/` and arms a five-minute systemd rollback timer. The role checks syntax and effective settings for root and the administrator from the probe address, reloads SSH, then verifies another independent login before committing. Failures trigger restoration. If the controller disconnects, the host timer handles recovery. The transient timer cannot survive a reboot. Check other Match contexts separately. The SSH transaction covers only the managed SSH snippets.

## Codex operations skill

Open the repository in Codex and invoke [`$server-ops`](.agents/skills/server-ops/SKILL.md) from the repository root. The skill guides Codex in selecting tags, checking target scope and verifying results. Ansible executes the playbook on the designated hosts. No agent installation is required on the servers.

Example request: `$server-ops Run a read-only security check for the staging inventory group, save reports and explain the findings.`

## Layout

```text
site.yml
inventory/example.ini
roles/
  node_exporter/
    defaults/main.yml
    tasks/main.yml
    handlers/main.yml
    templates/node_exporter.service.j2
```

## Install

Create an inventory (the included example is intentionally not a deployable host):

```ini
[servers]
server1 ansible_host=192.0.2.10 ansible_user=ubuntu
```

Run:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags node_exporter
```

Defaults:

| Setting | Value |
| --- | --- |
| Version | `1.12.1` |
| Binary | `/usr/local/bin/node_exporter` |
| systemd service | `node_exporter.service` |
| Account | `node_exporter:node_exporter` (system user/group) |
| Listen address | `:8220` |
| Startup | enabled at boot |

The role downloads the upstream release, verifies its official SHA256 checksum, installs the binary and configures systemd. It skips downloading when the requested version is already installed.

## Upgrade

Override the version; the same command works for installation and upgrade:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags node_exporter \
  -e node_exporter_version=1.12.2
```

Replace `1.12.2` with an **actually published** release version. The role reads `sha256sums.txt` from that release automatically; it does not assume that version exists.

To change the port:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags node_exporter \
  -e node_exporter_listen_address=:8221
```

## Verify

```bash
systemctl status node_exporter
/usr/local/bin/node_exporter --version
curl -fsS http://127.0.0.1:8220/metrics
```

**Security:** the default `:8220` listens on all interfaces, matching the requested configuration. Restrict inbound TCP 8220 to your Prometheus scrapers via the host firewall or cloud security groups; do not expose it publicly unless intended.

## Docker (Ubuntu 26.04 or newer)

The Docker role uses the **official Docker APT stable repository** (not get.docker.com). It installs Docker Engine + CLI, containerd.io, Buildx and Compose plugins, configures docker/containerd services to start at boot, and adds the SSH login user to the `docker` group (equivalent to `sudo gpasswd -a <user> docker`).

**Recommended inventory:** specify `ansible_user` so the correct account is added:

```ini
[servers]
myserver ansible_host=192.0.2.10 ansible_user=ubuntu
```

First-time installation uses the latest **stable** package versions available for that Ubuntu release. Re-running the playbook **does not upgrade already-installed Docker packages** unless a specific Engine/CLI version is supplied:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags docker
```

Install or configure Node Exporter and Docker together (without automatically upgrading existing Docker packages):

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags node_exporter,docker
```

To **pin or upgrade to a specific Docker Engine version**, first run `apt-cache madison docker-ce` on a target server after the official Docker repository has been configured, then pass the exact complete Debian package version (including epoch and Ubuntu codename):

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags docker \
  -e 'docker_apt_version=5:29.10.2-1~ubuntu.26.04~resolute'
```

The version above is **an example format**, not a guarantee that the package exists in the current repository. With a pinned version, only Docker Engine and Docker CLI are pinned; the containerd, Buildx and Compose packages are installed from the repo, but aren't proactively upgraded if already present. Leave `docker_apt_version` empty to keep already-installed versions unchanged on later runs. Note that `apt upgrade` run outside this playbook can still upgrade Docker unless you hold/pin its packages.

**Single server without `hosts.ini`**

Replace `192.0.2.10` with the server IP and `ubuntu` with your SSH username. Keep the **trailing comma** inside the quotes so Ansible treats the IP as a one-host inventory. Add `-K` if sudo requires a password.

Install Docker or keep the installed version:

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags docker
```

Upgrade Engine and CLI on Ubuntu 26.04 after confirming the version with `apt-cache madison docker-ce`:

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags docker \
  -e 'docker_apt_version=5:29.10.2-1~ubuntu.26.04~resolute'
```

Override the group membership list if needed:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags docker \
  -e '{"docker_users":["ubuntu","ckb"]}'
```

Check after deployment:

```bash
docker --version
docker compose version
systemctl is-active docker containerd
id -nG ubuntu
```

**Important:**
- Group membership becomes effective for new login sessions; reconnect SSH or run `newgrp docker`.
- Members of the `docker` group effectively have root-level permissions; add only trusted users.
- If Ubuntu distribution Docker/containerd packages are installed, the role **stops** rather than forcibly uninstalling existing services. Review package conflicts manually first.
- Explicit Docker Engine upgrades can restart the daemon; schedule changes on production hosts appropriately.\n- Ubuntu releases newer than 26.04 must have a published Docker stable repository for their codename; otherwise APT will fail rather than falling back to an older Ubuntu release.
- Docker-published container ports can bypass parts of UFW/firewalld policy; review security groups and the `DOCKER-USER` firewall chain.

## Nginx source build (Ubuntu 26.04+)

Installs **nginx 1.30.9** from the official nginx.org source tarball into `/usr/local/nginx`. Builds support for HTTP TLS, HTTP/2, real IP, gzip_static, status and TCP/UDP stream proxying with TLS/SNI preread.

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags nginx
```

The role installs `build-essential`, `libpcre2-dev`, `libssl-dev`, and `zlib1g-dev`, compiles Nginx, creates a systemd service and enables it at boot. The default Nginx configuration lives in `/usr/local/nginx/conf/nginx.conf`. **Existing Nginx installations are not upgraded by default.** An initial installation creates the stock upstream configuration. Changing the binary does not automatically edit your existing configuration.

To explicitly upgrade to a published version, set both the target version and `nginx_upgrade=true`:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags nginx \
  -e nginx_version=1.30.9 -e nginx_upgrade=true
```

Use a *newer published version* for actual upgrades; the command above demonstrates the syntax. The role checks the installed binary version and only recompiles if different. During an upgrade it tests the new binary against the existing config before replacing the executable, keeps an Ansible backup of the previous binary, and restarts nginx via systemd to activate the new version. The upgrade deliberately does **not** run `make install`, so it does not overwrite existing `nginx.conf` or other installation configuration. Plan a maintenance window for any restart.

Additional compile flags can be supplied via `nginx_configure_extra_args`. For example, add `--with-http_auth_request_module` only if your configuration uses `auth_request`.

For strict source integrity checking, provide the independently verified source archive SHA256 with `nginx_source_sha256`. Otherwise the archive is downloaded over HTTPS without a pinned digest. The initial Nginx configuration may use port 80; ensure it does not conflict with an existing web server or Docker port mappings.

```bash
/usr/local/nginx/sbin/nginx -V
/usr/local/nginx/sbin/nginx -t
systemctl status nginx
```

To run selected roles together:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags node_exporter,docker,nginx
```

## Vector (Linux with systemd and glibc)

Run the optional Vector role explicitly with `--tags vector`. A plain playbook run skips it. To install on one server without creating `hosts.ini`, replace the IP and SSH username and keep the trailing comma.

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags vector
```

With an inventory, run `ansible-playbook -i inventory/hosts.ini site.yml --tags vector`. Use `--tags docker,vector` to install Docker first on supported Ubuntu hosts.

The role verifies the SHA256 of the official Vector 0.64.0 archive for x86_64 or aarch64. It installs a missing binary at `/home/ckb/vector/vector` and preserves existing binaries and `vector.yaml` files. It creates a non-login account if `ckb` is missing. Override `vector_user`, `vector_group` or `vector_dir` to change the defaults.

The role validates the configuration, manages `/etc/systemd/system/vector.service` and enables it at boot. The service runs as `ckb:ckb` with the supplementary `docker` group and restarts after five seconds on exit. Docker socket access grants root-equivalent privileges. Use a trusted service account.

The starter config sends only Vector's internal logs to the local journal. To collect container logs, configure the sources and sinks in `/home/ckb/vector/vector.yaml`. After editing, validate and restart on the server:

```bash
sudo runuser -u ckb -g ckb -G docker -- /home/ckb/vector/vector validate --no-environment /home/ckb/vector/vector.yaml &&
  sudo systemctl restart vector
systemctl status vector
sudo journalctl -u vector -n 30 --no-pager
```

## Fail2Ban for SSH (Ubuntu 26.04+)

Fail2Ban is opt-in. The role installs Ubuntu's `fail2ban` package, enables
the `sshd` jail, and reads failed SSH logins from the systemd journal.
The jail uses the aggressive SSH filter and bans an IP for 24 hours after
three matched failures within three minutes.

Enable it for selected hosts or an inventory group by setting
`fail2ban_enabled=true`. For example:

```ini
[servers]
server1 ansible_host=192.0.2.10 ansible_user=ubuntu fail2ban_enabled=true
```

Deploy and verify:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags fail2ban
sudo fail2ban-client status sshd
```

Use the role for hosts that need additional protection from repeated SSH
authentication failures. For EC2, restrict SSH ingress in the security group
where possible. Setting `fail2ban_enabled=false` skips the role on that host.

## auditd (Ubuntu and Debian with systemd)

Use `--tags auditd` to install the distribution's Linux audit daemon, enable it at boot and verify that it is running. The target host needs kernel audit support. A normal playbook run skips this role.

For one server, replace the IP and SSH user and keep the trailing comma.

```bash
ansible-playbook -i '192.0.2.10,' -u ubuntu site.yml --tags auditd
```

For hosts in an inventory, run:

```bash
ansible-playbook -i inventory/hosts.ini site.yml --tags auditd
```

### Audit rules

On x86_64 and aarch64 the role manages `/etc/audit/rules.d/50-server-bootstrap.rules`. Pass `-e auditd_manage_rules=false` for installation only. This leaves any previously installed rules in place.

The following switches default to true. Each group records writes and attribute changes to existing files and directories. Missing targets and symlinks are skipped. Run the role again after installing applications or adding SSH keys.

| Switch | Audit key | Targets |
| --- | --- | --- |
| `auditd_audit_identity` | `identity` | passwd, shadow, group and gshadow |
| `auditd_audit_ssh` | `ssh_config`, `ssh_keys` | /etc/ssh and local authorized_keys under /root and /home/USER/.ssh |
| `auditd_audit_sudo` | `sudo_config` | sudoers and sudoers.d |
| `auditd_audit_cron` | `cron` | System crontab, cron directories and spool |
| `auditd_audit_systemd` | `systemd` | /etc/systemd/system |
| `auditd_audit_docker` | `docker_config` | /etc/docker |
| `auditd_audit_nginx` | `nginx_config` | conf under nginx_prefix |
| `auditd_audit_vector` | `vector_config` | vector.yaml under vector_dir |
| `auditd_audit_config` | `audit_config` | /etc/audit |

Command auditing is off by default. Set `auditd_audit_privileged_commands=true` for execve and execveat with effective UID 0 and a login UID of at least 1000 (excluding unset). Setting `auditd_audit_all_commands=true` takes precedence and records these system calls for all users, including services. Arguments can contain secrets and logs can grow quickly. Shell builtins do not necessarily execute a program.

Changes trigger `augenrules --load` without restarting auditd. Review existing policy before deployment. This reloads all persistent rule files and a distribution `-D` directive can clear runtime-only rules. A locked kernel policy blocks changes. After fixing a load failure, retry with `-e auditd_force_reload=true`.

Check the service and active rules on the target host. Use `sudo ausearch -k identity -ts today -i` to inspect account changes.

```bash
systemctl is-enabled auditd
systemctl is-active auditd
sudo auditctl -s
sudo auditctl -l
```
