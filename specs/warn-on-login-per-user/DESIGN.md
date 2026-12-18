# Design: Per-User Login Warnings (`warnOnLogin`)

## Architecture & Data Flow
- `nix/modules/ssh.nix`:
  - `warnOnLoginSnippet` is wired into `environment.interactiveShellInit` when `cfg.warnOnLogin` is `true`.
  - Remove the `_syna_is_priv` (`id -u == 0` / `requireForGroups`) branch that concatenated `/run/syna/ssh.warnings`, `/run/syna/ssh.github.warnings`, and `/run/syna/agenix.warnings`.
  - Resolve the current username via `$(id -un 2>/dev/null || printf '%s' "${USER:-}")`.
  - Iterate over `/run/syna/ssh.warnings` and `/run/syna/ssh.github.warnings` (when non-empty), matching each line via POSIX `case " $_syna_line " in *" user=${_syna_u} "*)`.
  - Print the banner and matched lines to stderr only when at least one line matches; unset `_syna_u`, `_syna_matched`, `_syna_f`, `_syna_line`.
  - Update the `warnOnLogin` option description to state per-user filtering.
- `contrib/profile.d/syna-warnings.sh`:
  - Mirror the exact same POSIX shell filtering over `/run/syna/ssh.warnings` and `/run/syna/ssh.github.warnings` (removing the `wheel`/`sudo`/`root` fleet dump and `recipients.warnings` cat).
- `README.md`:
  - Update the inline comment for `warnOnLogin = true` to note per-user filtering.

## Invariants
- Every user-scoped warning written by `nix/modules/ssh.nix`, `src/enforce.rs`, and `src/github.rs` contains `user=<username>` as a standalone whitespace-delimited token (either at start of line or preceded by a space, and followed by a space).
- Wrapping each line as `" $_syna_line "` and matching `*" user=${_syna_u} "*` enforces exact token boundaries without regex metacharacter hazards (e.g., usernames with `.` or `-`) and spawns no external processes (`grep`/`awk`/`cat`).

## Edge Cases
- Empty username (`id -un` fails and `USER` unset): guarded by `[ -n "$_syna_u" ]`, prints nothing.
- Line without trailing newline: `while IFS= read -r _syna_line || [ -n "$_syna_line" ]` preserves the final line.
- Missing or zero-byte warning files: skipped by `[ -s "$_syna_f" ] || continue`.
- POSIX shell compatibility (`sh`, `bash`, `dash`, `zsh`): uses only POSIX parameter expansion, `case`, `read`, `printf`, and `unset`.

## Verification
- Hermetic Nix sandbox derivation `vmWarnOnLogin` in `nix/tests/syna-ssh.nix` (included in `syna-ssh-tests` and `passthru`):
  - Evaluates `sshModule` with `warnOnLogin = true` and `warnOnLogin = false`.
  - Rewrites `/run/syna` to a sandbox temp directory and runs both the evaluated `interactiveShellInit` and `contrib/profile.d/syna-warnings.sh` under `bash`, `dash`, and `zsh` with stubbed `id` for `alice` (`wheel`), `root` (`uid=0`), `al`, `carol` (no warnings), and unset `SSH_CONNECTION`.
  - Verifies AC1–AC5 and confirms no `_syna_*` variables remain set.
