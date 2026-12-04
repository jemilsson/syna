# Install as /etc/profile.d/syna-warnings.sh (mode 0644).
# Prints syna attestation and key-policy warnings on interactive SSH logins.

if [ -n "${SSH_CONNECTION:-}" ]; then
  _syna_is_priv=0
  if [ "$(id -u)" -eq 0 ]; then
    _syna_is_priv=1
  else
    case " $(id -Gn 2>/dev/null) " in
      *" wheel "*|*" sudo "*)
        _syna_is_priv=1
        ;;
    esac
  fi

  if [ "$_syna_is_priv" -eq 1 ]; then
    if [ -s /run/syna/ssh.warnings ] || [ -s /run/syna/recipients.warnings ]; then
      printf '\n=== syna attestation & key-policy warnings ===\n' >&2
      [ -s /run/syna/ssh.warnings ] && cat /run/syna/ssh.warnings >&2
      [ -s /run/syna/recipients.warnings ] && cat /run/syna/recipients.warnings >&2
      printf '==============================================\n\n' >&2
    fi
  elif [ -s /run/syna/ssh.warnings ]; then
    _syna_u="${USER:-$(id -un 2>/dev/null || true)}"
    _syna_matched=$(grep -F "user=${_syna_u} " /run/syna/ssh.warnings 2>/dev/null || true)
    if [ -n "$_syna_matched" ]; then
      printf '\n=== syna SSH key warnings (user=%s) ===\n' "$_syna_u" >&2
      printf '%s\n' "$_syna_matched" >&2
      printf '==========================================\n\n' >&2
    fi
  fi

  unset _syna_is_priv _syna_u _syna_matched
fi
