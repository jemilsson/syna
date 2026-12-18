# Install as /etc/profile.d/syna-warnings.sh (mode 0644).
# Prints syna SSH key warnings for the logging-in user on interactive SSH logins.

if [ -n "${SSH_CONNECTION:-}" ]; then
  if [ -s /run/syna/ssh.warnings ] || [ -s /run/syna/ssh.github.warnings ]; then
    _syna_u="$(id -un 2>/dev/null || printf '%s' "${USER:-}")"
    if [ -n "$_syna_u" ]; then
      _syna_matched=""
      for _syna_f in /run/syna/ssh.warnings /run/syna/ssh.github.warnings; do
        [ -s "$_syna_f" ] || continue
        while IFS= read -r _syna_line || [ -n "$_syna_line" ]; do
          case " $_syna_line " in
            *" user=${_syna_u} "*)
              _syna_matched="${_syna_matched}${_syna_matched:+
}${_syna_line}"
              ;;
          esac
        done < "$_syna_f"
      done
      if [ -n "$_syna_matched" ]; then
        printf '\n=== syna SSH key warnings (user=%s) ===\n' "$_syna_u" >&2
        printf '%s\n' "$_syna_matched" >&2
        printf '==========================================\n\n' >&2
      fi
    fi
    unset _syna_u _syna_matched _syna_f _syna_line
  fi
fi
