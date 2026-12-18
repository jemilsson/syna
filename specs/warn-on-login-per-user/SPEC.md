# Spec: Per-User Login Warnings (`warnOnLogin`)

## Goal
Ensure interactive SSH login warnings (`services.syna.ssh.warnOnLogin` and `contrib/profile.d/syna-warnings.sh`) only display warnings belonging to the user logging in, even when that user is `root` or a member of `wheel` / `requireForGroups`.

## Requirements
- **R1**: Interactive SSH logins (`SSH_CONNECTION` non-empty) must filter `/run/syna/ssh.warnings` and `/run/syna/ssh.github.warnings` to lines carrying the exact whitespace-delimited token `user=<login-user>`, regardless of UID (`0` or non-zero) or group membership (`wheel`, `sudo`, `requireForGroups`).
- **R2**: Login warnings must not print other users' warnings, host-key warnings, or `/run/syna/agenix.warnings` / `/run/syna/recipients.warnings`.
- **R3**: Matching must prevent partial username collisions (`user=al` must not match `user=alice`; `user=alice` must not match `user=alice2` or `foo_user=alice`).
- **R4**: When the logging-in user has no matching warnings, or when `SSH_CONNECTION` is unset, or when `services.syna.ssh.warnOnLogin = false`, nothing is printed to stdout or stderr.
- **R5**: Both `nix/modules/ssh.nix` (`warnOnLoginSnippet`) and `contrib/profile.d/syna-warnings.sh` must implement the same per-user filtering in POSIX shell without leaking temporary shell variables.

## Non-Goals
- Changing the format or contents of `/run/syna/ssh.warnings`, `/run/syna/ssh.github.warnings`, or `/run/syna/agenix.warnings` (full fleet warnings remain readable on disk and in systemd logs).
- Adding a new NixOS option for fleet-wide login banners.

## Acceptance Criteria
- **AC1 (R1, R2)**: A `wheel` user (`alice`) logging in with `SSH_CONNECTION` set sees `alice`'s lines from `ssh.warnings` and `ssh.github.warnings`, and sees zero lines for `bob`, `host_key`, or `agenix.warnings`.
- **AC2 (R1, R2)**: `root` (`id -u == 0`) logging in with `SSH_CONNECTION` set sees only `user=root` lines and zero lines for `alice`, `bob`, `host_key`, or `agenix.warnings`.
- **AC3 (R3)**: User `al` sees only `user=al` lines (not `user=alice`), and `alice` does not match `user=alice2` or `other_user=alice`.
- **AC4 (R4)**: A user with no warnings (`carol`), a non-SSH shell (`SSH_CONNECTION` unset), and `warnOnLogin = false` produce empty output / empty `interactiveShellInit`.
- **AC5 (R5)**: `contrib/profile.d/syna-warnings.sh` passes the same scenarios as `warnOnLoginSnippet` and unsets all `_syna_*` variables.
