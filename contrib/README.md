# Non-NixOS and CI Deployment Templates

This directory provides ready-to-copy configuration files for enforcing `syna`
attestation and `keyPolicy` rules outside NixOS.

## Contents

* [`syna-policy.example.json`](syna-policy.example.json): sample policy config
  for `syna enforce --config /etc/syna/policy.json`.
* [`systemd/syna-enforce.service`](systemd/syna-enforce.service): boot-time
  oneshot unit running before `sshd`.
* [`systemd/syna-enforce.timer`](systemd/syna-enforce.timer): daily timer so
  expired waivers and `enforce_after` cutoffs take effect without a reboot.
* [`sshd/50-syna.conf`](sshd/50-syna.conf): OpenSSH drop-in locking key lookup
  to `/run/syna/authorized_keys.d/%u`.
* [`profile.d/syna-warnings.sh`](profile.d/syna-warnings.sh): POSIX shell
  snippet surfacing `/run/syna/*.warnings` on interactive SSH logins.

## Linux (Debian, Ubuntu, RHEL, Fedora, Arch)

1. Install the `syna` binary:

   ```sh
   sudo install -m 0755 target/release/syna /usr/local/bin/syna
   ```

2. Create the configuration directory and write your policy:

   ```sh
   sudo install -d -m 0755 /etc/syna/bundles
   sudo install -m 0644 contrib/syna-policy.example.json /etc/syna/policy.json
   ```

   Edit `/etc/syna/policy.json` with your users, keys, `.syna` bundle paths,
   and waivers, then validate it with a dry run:

   ```sh
   sudo /usr/local/bin/syna enforce --config /etc/syna/policy.json --dry-run
   ```

3. Install the systemd units and run the first enforcement pass before locking
   down `sshd`:

   ```sh
   sudo install -m 0644 contrib/systemd/syna-enforce.service /etc/systemd/system/
   sudo install -m 0644 contrib/systemd/syna-enforce.timer /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now syna-enforce.service syna-enforce.timer
   ```

   To ensure daily timer runs re-execute enforcement even though
   `syna-enforce.service` sets `RemainAfterExit=yes`, either add a companion
   `syna-enforce-daily.service` with `RemainAfterExit=no` (and point
   `syna-enforce.timer` at it via `Unit=syna-enforce-daily.service`) or use
   `systemctl restart syna-enforce.service` in a scheduled job.

4. Install the OpenSSH drop-in and login warning hook, then reload `sshd`:

   ```sh
   sudo install -m 0644 contrib/sshd/50-syna.conf /etc/ssh/sshd_config.d/50-syna.conf
   sudo install -m 0644 contrib/profile.d/syna-warnings.sh /etc/profile.d/syna-warnings.sh
   sudo sshd -t && sudo systemctl reload sshd   # use 'ssh' on Debian/Ubuntu
   ```

   Verify `/etc/ssh/sshd_config` includes `/etc/ssh/sshd_config.d/*.conf` and
   has no earlier `AuthorizedKeysFile`, `AuthorizedKeysCommand`, or `Match`
   override.

## macOS and BSD

macOS (`launchd`) and BSD (`rc.d`) do not use systemd or `/etc/ssh/sshd_config.d`
by default:

1. Install `syna` to `/usr/local/bin/syna` and place your policy at
   `/etc/syna/policy.json` (set `ssh.output_dir` to `/var/run/syna/authorized_keys.d`
   on systems where `/run` does not exist).
2. Run `syna enforce --config /etc/syna/policy.json` at boot and once daily via
   a `launchd` `LaunchDaemon` (`RunAtLoad` + `StartCalendarInterval`) on macOS
   or `cron` / `periodic` on BSD.
3. Add the directives from [`sshd/50-syna.conf`](sshd/50-syna.conf) (adjusted
   for your `output_dir`) directly to `/etc/ssh/sshd_config` before any `Match`
   blocks, then run `sshd -t` and reload `sshd`.
4. Source [`profile.d/syna-warnings.sh`](profile.d/syna-warnings.sh) from
   `/etc/profile` or `/etc/zprofile` if desired.

## CI and GitOps

Run `syna` in pull-request checks to block unattested keys, expired waivers, or
weak algorithms before deployment:

```sh
# Validate the full policy config without modifying /run/syna:
syna enforce --config policy.json --dry-run

# Check age/SSH recipients in a SOPS config against keyPolicy:
syna check-recipients --sops .sops.yaml

# Check a plain newline-delimited recipient/public-key file:
syna check-recipients --file recipients.txt
```

Pass global policy flags before `check-recipients` (for example,
`syna --json --classical-min-ecc-bits 384 check-recipients --sops .sops.yaml`)
to emit structured JSON results in CI logs.
