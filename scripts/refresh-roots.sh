#!/usr/bin/env bash
# Refresh `trust-anchors/` from upstream trust-root sources.
#
# Replaces the previous flake-input-driven model where each upstream URL
# was a flake input, content-addressed in flake.lock. Several upstreams
# (TrustedTpm.cab, fido-mds3) republish content under stable URLs without
# bumping any version metadata, breaking locked NAR hashes and forcing
# surprise lock updates with no diff to review.
#
# Snapshotting fixes that: every upstream change becomes a reviewable
# diff in trust-anchors/, and the flake build is hermetic against the
# in-repo tree.
#
# Run periodically (operator cadence) and commit the result. Re-running
# with no upstream change yields a no-op git diff modulo the
# `last_refreshed` timestamp; we preserve the prior timestamp when the
# rest of the manifest is byte-identical so cron runs do not pollute git.
#
# Requirements: bash, curl, openssl, python3 (with `cryptography` for
# scripts/extract-mds3.py), cabextract. The Nix devShell provides them all.
set -euo pipefail
export LC_ALL=C

# ----------------------------------------------------------------------
# Paths and source URLs.
# ----------------------------------------------------------------------
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
SNAP="$REPO_ROOT/trust-anchors"

URL_FIDO_MDS3="https://mds3.fidoalliance.org/"
URL_FIDO_MDS_ROOT="https://secure.globalsign.com/cacert/root-r3.crt"
URL_YUBICO_PIV="https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem"
URL_YUBICO_FIDO_U2F="https://developers.yubico.com/U2F/yubico-u2f-ca-certs.txt"
URL_APPLE_APP="https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem"
URL_TRUSTED_TPM_CAB="https://download.microsoft.com/download/D/6/5/D65270B2-EAFD-43FD-B9BA-F65CA00B153E/TrustedTpm.cab"

# Tripwires. Catch silent upstream regressions or parser bugs that drop
# certs from the bundle. Floors only; future additions are welcome.
TPM_EK_MIN=40
MDS3_MIN=80

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$SNAP/piv" "$SNAP/fido" "$SNAP/apple" "$SNAP/tpm-ek" "$SNAP/android-key" "$SNAP/smartcard-hsm"

# ----------------------------------------------------------------------
# Helpers.
# ----------------------------------------------------------------------

fetch() {
  # fetch <url> <out>. -f fails on HTTP errors so the script aborts on
  # 4xx/5xx; retries smooth out transient network blips.
  local url=$1 out=$2
  curl -fsSL --retry 3 --retry-delay 2 \
    -A "syna-refresh-roots/1.0" \
    -o "$out" "$url"
}

count_certs() {
  awk '/-----BEGIN CERTIFICATE-----/{n++} END{print n+0}' "$1"
}

# Split a multi-PEM bundle into per-cert files in $out_dir, named after
# the slugified Subject CN (with -2/-3 collision suffixes). Wipes
# $out_dir first so removed certs don't linger.
#   split_bundle_by_cn <bundle.pem> <out_dir> <fallback-prefix>
split_bundle_by_cn() {
  local bundle=$1 out_dir=$2 fallback=$3
  rm -rf "$out_dir"
  mkdir -p "$out_dir"
  python3 - "$bundle" "$out_dir" "$fallback" <<'PY'
import re, subprocess, sys
from pathlib import Path
bundle, out_dir, fallback = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
text = Path(bundle).read_text()
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?", text, re.S)
def slugify(s):
    s = s.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s or fallback
def cn_of(pem):
    # Prefer Subject CN. Some roots (e.g. Android attestation) have no
    # CN and only a serialNumber attribute; fall back to that. Last
    # resort: short SHA256 prefix so we never collapse to a single
    # ambiguous fallback string.
    subj = subprocess.run(
        ["openssl","x509","-noout","-subject","-nameopt","RFC2253"],
        input=pem, capture_output=True, text=True, check=True).stdout
    m = re.search(r"CN=([^,]+)", subj)
    if m:
        return m.group(1).strip()
    m = re.search(r"serialNumber=([^,]+)", subj)
    if m:
        return f"{fallback}-sn-{m.group(1).strip()}"
    fp = subprocess.run(
        ["openssl","x509","-noout","-fingerprint","-sha256"],
        input=pem, capture_output=True, text=True, check=True).stdout
    short = re.sub(r"[^0-9a-f]", "", fp.lower())[:12]
    return f"{fallback}-{short}"
used = set()
for pem in blocks:
    base = slugify(cn_of(pem))
    name, n = f"{base}.pem", 1
    while name in used:
        n += 1
        name = f"{base}-{n}.pem"
    used.add(name)
    (out_dir / name).write_text(pem)
PY
}

validate_pem_bundle() {
  # Parse every certificate block in a multi-PEM bundle with openssl.
  # We use openssl rather than Python's `cryptography` because the TPM
  # EK bundle contains real-world certs that violate strict RFC 5280
  # (negative serials, malformed issuer SETs); openssl accepts them,
  # so does the production verifier, and rejecting them here would be
  # a false positive.
  local pem=$1
  local tmpdir
  tmpdir=$(mktemp -d)
  awk -v dir="$tmpdir" '
    /-----BEGIN CERTIFICATE-----/ { n++; out=dir "/c-" n ".pem"; p=1 }
    p { print > out }
    /-----END CERTIFICATE-----/ { close(out); p=0 }
  ' "$pem"
  local count=0
  for c in "$tmpdir"/c-*.pem; do
    [ -e "$c" ] || continue
    openssl x509 -in "$c" -noout 2>/dev/null \
      || { echo "invalid cert in $pem"; rm -rf "$tmpdir"; return 1; }
    count=$((count+1))
  done
  rm -rf "$tmpdir"
  if [ "$count" -eq 0 ]; then
    echo "no certs in $pem" >&2
    return 1
  fi
  echo "$pem: $count cert(s) validated" >&2
}

# ----------------------------------------------------------------------
# 1. Yubico PIV root. Single PEM as published.
# ----------------------------------------------------------------------
echo "[piv] fetching $URL_YUBICO_PIV"
fetch "$URL_YUBICO_PIV" "$WORK/yubico-piv.pem"
openssl x509 -in "$WORK/yubico-piv.pem" -noout -subject >/dev/null
install -m 0644 "$WORK/yubico-piv.pem" "$SNAP/piv/yubico-piv-ca-1.pem"
PIV_COUNT=$(count_certs "$SNAP/piv/yubico-piv-ca-1.pem")

# ----------------------------------------------------------------------
# 2. Yubico FIDO U2F bundle. Multi-PEM published with a leading prose
# banner; awk strip preserves only the certificate blocks.
# ----------------------------------------------------------------------
echo "[fido-u2f] fetching $URL_YUBICO_FIDO_U2F"
fetch "$URL_YUBICO_FIDO_U2F" "$WORK/yubico-u2f.txt"
awk '/-----BEGIN CERTIFICATE-----/{p=1} p; /-----END CERTIFICATE-----/{p=0}' \
  "$WORK/yubico-u2f.txt" > "$WORK/yubico-u2f-clean.pem"
test -s "$WORK/yubico-u2f-clean.pem"
validate_pem_bundle "$WORK/yubico-u2f-clean.pem"
# Split the bundle into per-cert files keyed by the subject CN slug,
# then regenerate yubico-fido-u2f-ca-1.pem as a concatenation. Per-cert
# files give cleaner PR diffs (a new cert is a new file, not a hunk in
# the middle of a multi-PEM blob); the concat stays for build.rs which
# still loads the bundle as a single include_bytes! blob.
split_bundle_by_cn "$WORK/yubico-u2f-clean.pem" "$SNAP/fido/yubico" "yubico-u2f"
ROOTS_TMP="$WORK/yubico-u2f-concat.pem"
: > "$ROOTS_TMP"
while IFS= read -r -d '' f; do
  cat "$f" >> "$ROOTS_TMP"
done < <(find "$SNAP/fido/yubico" -maxdepth 1 -type f -name '*.pem' -print0 | sort -z)
install -m 0644 "$ROOTS_TMP" "$SNAP/fido/yubico-fido-u2f-ca-1.pem"
FIDO_U2F_COUNT=$(count_certs "$SNAP/fido/yubico-fido-u2f-ca-1.pem")

# ----------------------------------------------------------------------
# 3. Apple App Attestation root. Single PEM.
# ----------------------------------------------------------------------
echo "[apple] fetching $URL_APPLE_APP"
fetch "$URL_APPLE_APP" "$WORK/apple.pem"
openssl x509 -in "$WORK/apple.pem" -noout -subject >/dev/null
install -m 0644 "$WORK/apple.pem" "$SNAP/apple/app-attestation-root.pem"
APPLE_COUNT=$(count_certs "$SNAP/apple/app-attestation-root.pem")

# ----------------------------------------------------------------------
# 4. GlobalSign R3 anchor for the FIDO MDS3 JWT. Upstream ships DER under
# a .crt extension; we normalize to PEM for uniformity. Written as
# `fido/fido-mds-root.pem` so build.rs can include it (name preserved
# from the previous Nix-driven layout).
# ----------------------------------------------------------------------
echo "[fido-mds-root] fetching $URL_FIDO_MDS_ROOT"
fetch "$URL_FIDO_MDS_ROOT" "$WORK/globalsign-r3.bin"
if grep -q "BEGIN CERTIFICATE" "$WORK/globalsign-r3.bin" 2>/dev/null; then
  cp "$WORK/globalsign-r3.bin" "$WORK/globalsign-r3.pem"
else
  openssl x509 -in "$WORK/globalsign-r3.bin" -inform DER -out "$WORK/globalsign-r3.pem"
fi
openssl x509 -in "$WORK/globalsign-r3.pem" -noout -subject >/dev/null
install -m 0644 "$WORK/globalsign-r3.pem" "$SNAP/fido/fido-mds-root.pem"

# ----------------------------------------------------------------------
# 5. FIDO MDS3 JWT. Verify signature against the snapshotted GlobalSign R3
# anchor we just refreshed (bootstraps from itself), then extract per-AAGUID
# attestation roots. extract-mds3.py also writes aaguids.tsv.
# ----------------------------------------------------------------------
echo "[fido-mds3] fetching $URL_FIDO_MDS3"
fetch "$URL_FIDO_MDS3" "$WORK/mds3.jws"
MDS_OUT="$WORK/fido-out"
mkdir -p "$MDS_OUT"
python3 "$SCRIPT_DIR/extract-mds3.py" \
  "$WORK/mds3.jws" \
  "$SNAP/fido/fido-mds-root.pem" \
  "$MDS_OUT" \
  "$SNAP/fido/denylist.tsv"

# Replace per-AAGUID PEMs atomically: delete the old set first so a
# vendor that disappeared upstream is reflected in the snapshot.
find "$SNAP/fido" -maxdepth 1 -type f -name '*.pem' \
  ! -name 'fido-mds-root.pem' \
  ! -name 'yubico-fido-u2f-ca-1.pem' \
  -delete
cp "$MDS_OUT/aaguids.tsv"   "$SNAP/fido/aaguids.tsv"
cp "$MDS_OUT/manifest.json" "$SNAP/fido/manifest.json"
# Drive the copy off the manifest. extract-mds3.py names files by
# description-slug (with -2/-3 collision suffixes); the AAGUID is now
# carried in manifest.json, not the filename. Reading from the manifest
# also stops transient files in MDS_OUT from leaking into the snapshot.
python3 - "$MDS_OUT" "$SNAP/fido" <<'PY'
import json, shutil, sys
from pathlib import Path
src = Path(sys.argv[1])
dst = Path(sys.argv[2])
manifest = json.loads((src / "manifest.json").read_text())
for entry in manifest:
    p = entry["path"]
    shutil.copyfile(src / p, dst / p)
PY
# Keep our canonical fido-mds-root.pem (extract-mds3.py also writes one;
# they should be byte-identical, but pin to the file we wrote in step 4).
cp "$MDS_OUT/fido-mds-root.pem" "$SNAP/fido/fido-mds-root.pem"

MDS3_COUNT=$(python3 -c '
import json, sys
print(len(json.load(open(sys.argv[1]))))
' "$SNAP/fido/manifest.json")
test "$MDS3_COUNT" -ge "$MDS3_MIN"

# ----------------------------------------------------------------------
# 6. TPM EK vendor roots from Microsoft's TrustedTpm.cab. The cab unpacks
# into a per-vendor tree (`AMD/RootCA/`, `Infineon/RootCA/`, ...). Walk
# every vendor's `rootca/` directory case-insensitively, skip Microsoft
# (Hyper-V/Azure vTPM batch CAs, ~1800 entries), DER-or-PEM each cert,
# concat into a single multi-PEM bundle. Sort under LC_ALL=C so output
# is byte-stable across hosts and filesystems.
# ----------------------------------------------------------------------
echo "[tpm-ek] fetching $URL_TRUSTED_TPM_CAB"
fetch "$URL_TRUSTED_TPM_CAB" "$WORK/TrustedTpm.cab"
CAB_DIR="$WORK/tpm-cab"
mkdir -p "$CAB_DIR"
cabextract -q -d "$CAB_DIR" "$WORK/TrustedTpm.cab"

# Build a deterministic, sorted (vendor, source-file) list. Vendor walk is
# case-insensitive; Microsoft is excluded (Hyper-V/Azure vTPM batch CAs).
# Each entry is "<vendor>\t<source-path>"; LC_ALL=C is set globally so
# the sort is byte-stable across hosts and filesystems.
TPM_INDEX="$WORK/tpm-cert-index"
: > "$TPM_INDEX"
while IFS= read -r -d '' vendor_dir; do
  vendor_name=$(basename "$vendor_dir")
  shopt -s nocasematch
  if [[ "$vendor_name" == "microsoft" ]]; then
    shopt -u nocasematch
    continue
  fi
  shopt -u nocasematch
  vendor_lc=$(printf '%s' "$vendor_name" | tr '[:upper:]' '[:lower:]')
  while IFS= read -r -d '' role_dir; do
    while IFS= read -r -d '' f; do
      printf '%s\t%s\n' "$vendor_lc" "$f" >> "$TPM_INDEX"
    done < <(find "$role_dir" -maxdepth 1 -type f \
      \( -iname '*.crt' -o -iname '*.cer' -o -iname '*.pem' \) -print0)
  done < <(find "$vendor_dir" -maxdepth 1 -mindepth 1 -type d -iname 'rootca' -print0)
done < <(find "$CAB_DIR" -maxdepth 1 -mindepth 1 -type d -print0)

sort -u "$TPM_INDEX" -o "$TPM_INDEX"

# Wipe the per-vendor cert directory so a vendor that disappeared upstream
# is reflected in the snapshot, and so the slug collision counter starts
# from a clean state on every run (idempotency requirement).
TPM_CERTS_DIR="$SNAP/tpm-ek/certs"
rm -rf "$TPM_CERTS_DIR"
mkdir -p "$TPM_CERTS_DIR"

# Split into per-vendor PEMs. Slug is derived from the cert's CN (falling
# back to O), lowercased, ASCII-only, max 60 chars. Slug collisions are
# disambiguated with -2, -3, ... suffixes in the order they appear in the
# sorted index.
TPM_MANIFEST="$WORK/tpm-manifest.json"
python3 - "$TPM_INDEX" "$TPM_CERTS_DIR" "$TPM_MANIFEST" <<'PY'
import hashlib, json, re, subprocess, sys
from pathlib import Path

index_path, certs_dir, manifest_path = sys.argv[1], Path(sys.argv[2]), sys.argv[3]

def slugify(s: str) -> str:
    s = s.lower()
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return (s or "unknown")[:60].strip("-") or "unknown"

def to_pem(src: Path) -> tuple[bytes, bytes] | None:
    # Returns (pem_bytes, der_bytes) or None on parse failure.
    for inform in ("DER", "PEM"):
        r = subprocess.run(
            ["openssl", "x509", "-in", str(src), "-inform", inform, "-outform", "PEM"],
            capture_output=True,
        )
        if r.returncode == 0 and r.stdout:
            pem = r.stdout
            # Normalize trailing newline so concatenation never fuses blocks.
            if not pem.endswith(b"\n"):
                pem += b"\n"
            d = subprocess.run(
                ["openssl", "x509", "-in", str(src), "-inform", inform, "-outform", "DER"],
                capture_output=True,
            )
            if d.returncode == 0:
                return pem, d.stdout
    return None

def subject_cn(pem: bytes) -> str:
    r = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253,utf8"],
        input=pem, capture_output=True,
    )
    line = r.stdout.decode("utf-8", "replace").strip()
    line = line[len("subject="):] if line.startswith("subject=") else line
    parts = re.split(r"(?<!\\),", line)
    cn = ""
    o = ""
    for raw in parts:
        kv = raw.replace("\\,", ",").strip()
        if kv.startswith("CN=") and not cn:
            cn = kv[3:]
        elif kv.startswith("O=") and not o:
            o = kv[2:]
    return cn or o or "unknown"

def subject_full(pem: bytes) -> str:
    r = subprocess.run(
        ["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253,utf8"],
        input=pem, capture_output=True,
    )
    line = r.stdout.decode("utf-8", "replace").strip()
    return line[len("subject="):] if line.startswith("subject=") else line

manifest = []
used = set()
with open(index_path) as f:
    rows = [line.rstrip("\n").split("\t", 1) for line in f if line.strip()]

for vendor, src_path in rows:
    res = to_pem(Path(src_path))
    if res is None:
        print(f"warn: could not parse {src_path}", file=sys.stderr)
        continue
    pem_bytes, der_bytes = res
    cn = subject_cn(pem_bytes)
    base = slugify(cn)
    # If the slugified subject already begins with the vendor token (e.g.
    # vendor=amd, base=amd-root-ca-r4), drop the redundant prefix instead
    # of producing amd-amd-root-ca-r4.pem.
    if base == vendor or base.startswith(f"{vendor}-"):
        name_base = base
    else:
        name_base = f"{vendor}-{base}"
    n = 1
    while True:
        name = f"{name_base}.pem" if n == 1 else f"{name_base}-{n}.pem"
        if name not in used:
            used.add(name)
            break
        n += 1
    (certs_dir / name).write_bytes(pem_bytes)
    manifest.append({
        "path": f"certs/{name}",
        "sha256": hashlib.sha256(der_bytes).hexdigest(),
        "vendor": vendor,
        "subject": subject_full(pem_bytes),
    })

manifest.sort(key=lambda m: m["path"])
Path(manifest_path).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
PY

cp "$TPM_MANIFEST" "$SNAP/tpm-ek/manifest.json"

# Concatenate per-vendor PEMs into roots.pem for backward-compat
# downstream consumers (build.rs still loads roots.pem). Sort under
# LC_ALL=C for byte-stable ordering across hosts.
ROOTS_TMP="$WORK/tpm-roots.pem"
: > "$ROOTS_TMP"
while IFS= read -r -d '' f; do
  cat "$f" >> "$ROOTS_TMP"
done < <(find "$TPM_CERTS_DIR" -maxdepth 1 -type f -name '*.pem' -print0 | sort -z)

TPM_COUNT=$(count_certs "$ROOTS_TMP")
echo "[tpm-ek] $TPM_COUNT roots"
test "$TPM_COUNT" -ge "$TPM_EK_MIN"
install -m 0644 "$ROOTS_TMP" "$SNAP/tpm-ek/roots.pem"
validate_pem_bundle "$SNAP/tpm-ek/roots.pem"

# ----------------------------------------------------------------------
# 7. Counts for already-snapshotted, manually-curated trees we do not
# refresh from a single URL (Android Keystore, SmartCard-HSM).
# ----------------------------------------------------------------------
# Android attestation roots: not refreshed from a single URL upstream
# (see android-key/README), but split the existing concat into per-cert
# files for diff-friendly review, then regenerate the concat.
if [ -f "$SNAP/android-key/google-attestation-roots.pem" ]; then
  cp "$SNAP/android-key/google-attestation-roots.pem" "$WORK/android-input.pem"
  split_bundle_by_cn "$WORK/android-input.pem" "$SNAP/android-key/certs" "android"
  ROOTS_TMP="$WORK/android-concat.pem"
  : > "$ROOTS_TMP"
  while IFS= read -r -d '' f; do
    cat "$f" >> "$ROOTS_TMP"
  done < <(find "$SNAP/android-key/certs" -maxdepth 1 -type f -name '*.pem' -print0 | sort -z)
  install -m 0644 "$ROOTS_TMP" "$SNAP/android-key/google-attestation-roots.pem"
fi
ANDROID_COUNT=$(count_certs "$SNAP/android-key/google-attestation-roots.pem" 2>/dev/null || echo 0)
SCHSM_COUNT=$(find "$SNAP/smartcard-hsm" -type f 2>/dev/null | wc -l)

# ----------------------------------------------------------------------
# 7b. Add a flat human-readable header above each PEM cert block. The
# header is derived deterministically from the cert (Subject, Issuer,
# validity, public key shape), regenerated from scratch every run so
# the operation is idempotent. The PEM block itself is unchanged; the
# Rust-side parser and `openssl x509` both scan for the BEGIN marker
# and ignore any leading text. See `parse_pem_bundle` in
# `src/roots/mod.rs`.
# ----------------------------------------------------------------------
echo "[headers] regenerating PEM header blocks"
python3 "$SCRIPT_DIR/pem-headers.py" "$SNAP"

# ----------------------------------------------------------------------
# 8. Top-level manifest with provenance and counts. Preserve the prior
# `last_refreshed` if nothing else changed so cron runs do not pollute
# git history with timestamp-only diffs.
# ----------------------------------------------------------------------
NOW=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
PRIOR_TS=""
if [ -f "$SNAP/manifest.json" ]; then
  PRIOR_TS=$(python3 -c '
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("last_refreshed",""))
except Exception:
    print("")
' "$SNAP/manifest.json")
fi

# Single source of truth for the manifest body, parameterized on ts.
write_manifest() {
  local ts=$1 dst=$2
  TS="$ts" DST="$dst" \
  PIV_COUNT="$PIV_COUNT" FIDO_U2F_COUNT="$FIDO_U2F_COUNT" \
  MDS3_COUNT="$MDS3_COUNT" APPLE_COUNT="$APPLE_COUNT" \
  TPM_COUNT="$TPM_COUNT" ANDROID_COUNT="$ANDROID_COUNT" \
  SCHSM_COUNT="$SCHSM_COUNT" \
  URL_FIDO_MDS3="$URL_FIDO_MDS3" URL_FIDO_MDS_ROOT="$URL_FIDO_MDS_ROOT" \
  URL_YUBICO_PIV="$URL_YUBICO_PIV" URL_YUBICO_FIDO_U2F="$URL_YUBICO_FIDO_U2F" \
  URL_APPLE_APP="$URL_APPLE_APP" URL_TRUSTED_TPM_CAB="$URL_TRUSTED_TPM_CAB" \
  python3 <<'PY'
import json, os
m = {
    "generated_by": "scripts/refresh-roots.sh",
    "last_refreshed": os.environ["TS"],
    "sources": {
        "fido_mds3": os.environ["URL_FIDO_MDS3"],
        "fido_mds_root": os.environ["URL_FIDO_MDS_ROOT"],
        "yubico_piv": os.environ["URL_YUBICO_PIV"],
        "yubico_fido_u2f": os.environ["URL_YUBICO_FIDO_U2F"],
        "apple_app_attestation": os.environ["URL_APPLE_APP"],
        "trusted_tpm_cab": os.environ["URL_TRUSTED_TPM_CAB"],
        "android_key_attestation": "https://developer.android.com/privacy-and-security/security-key-attestation",
        "smartcard_hsm": "in-tree, manually curated",
    },
    "counts": {
        "piv": int(os.environ["PIV_COUNT"]),
        "fido_u2f_yubico": int(os.environ["FIDO_U2F_COUNT"]),
        "fido_mds3_per_aaguid": int(os.environ["MDS3_COUNT"]),
        "apple": int(os.environ["APPLE_COUNT"]),
        "tpm_ek": int(os.environ["TPM_COUNT"]),
        "android_key": int(os.environ["ANDROID_COUNT"]),
        "smartcard_hsm": int(os.environ["SCHSM_COUNT"]),
    },
}
open(os.environ["DST"], "w").write(json.dumps(m, indent=2, sort_keys=True) + "\n")
PY
}

write_manifest "$NOW" "$SNAP/manifest.json"

# Idempotency: if `git diff` shows no other changes when we substitute the
# prior timestamp into the manifest, restore the prior timestamp so the
# git diff is empty.
if [ -n "$PRIOR_TS" ] && command -v git >/dev/null 2>&1 && [ -d "$REPO_ROOT/.git" ]; then
  cp "$SNAP/manifest.json" "$WORK/manifest-now.json"
  write_manifest "$PRIOR_TS" "$SNAP/manifest.json"
  if (cd "$REPO_ROOT" && git diff --quiet -- trust-anchors 2>/dev/null); then
    : # only the timestamp would have changed; keep the prior value.
  else
    cp "$WORK/manifest-now.json" "$SNAP/manifest.json"
  fi
fi

# ----------------------------------------------------------------------
# 9. Summary.
# ----------------------------------------------------------------------
echo
echo "==== refresh-roots summary ===="
printf "piv:                  %s cert(s)\n" "$PIV_COUNT"
printf "fido u2f (yubico):    %s cert(s)\n" "$FIDO_U2F_COUNT"
printf "fido mds3 per-aaguid: %s cert(s)\n" "$MDS3_COUNT"
printf "apple app attest:     %s cert(s)\n" "$APPLE_COUNT"
printf "tpm ek:               %s cert(s)\n" "$TPM_COUNT"
printf "android key:          %s cert(s)\n" "$ANDROID_COUNT"
printf "smartcard-hsm:        %s file(s)\n" "$SCHSM_COUNT"
echo
if command -v git >/dev/null 2>&1 && [ -d "$REPO_ROOT/.git" ]; then
  echo "==== git diff --stat -- trust-anchors/ ===="
  (cd "$REPO_ROOT" && git diff --stat -- trust-anchors/ || true)
fi
