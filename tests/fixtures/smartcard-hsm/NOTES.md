# SmartCard-HSM CVC test fixtures

## Sources searched for real-device captures

Goal: real captured 4-cert chains (CVREQ -> C.DevAut -> C.DICA -> SRCA)
from a SmartCard-HSM / Nitrokey HSM 2, with full hex usable as a
positive integration test.

| Source | Result |
| --- | --- |
| https://github.com/CardContact/scsh-scripts (`sc-hsm/lib/smartcardhsm.js`) | Only the two SRCA roots `DESRCACC100001` and `UTSRCACC100001` are bundled as hex constants. No DICA, DevAut, or CVREQ samples. |
| https://github.com/CardContact/sc-hsm-embedded | No `.cvc` files; no embedded hex chains. |
| https://github.com/CardContact/sc-hsm-sdk-scripts | Repository is not publicly accessible (404 on anonymous clone) even though the smartcard-hsm.com blog references `key-attestation.js` as living there. |
| https://github.com/OpenSC/OpenSC (`src/tests/p11test/sc-hsm_ref.json`) | PKCS#11 mechanism reference output only; no CVC bytes. |
| https://github.com/polhenarejos/pycvc | CVC parser library; tests are CLI/bit-pack tests, no real SmartCard-HSM device chains. |
| https://github.com/Keyfactor/ejbca-cert-cvc | EAC ePassport CVCs; different scheme (CVCA / DV / IS) and different roots, not SmartCard-HSM. |
| smartcard-hsm.com blog "Remote Key Attestation explained" (2024-02-24) | Shows TR-03110 TLV breakdown of an attestation request and partial hex of individual fields, but truncates the full certificate hex (no complete CVC reproducible). |
| Nitrokey support forum (`/t/2708`, `/t/7484`) | Discussion only, no hex dumps published. |
| Code search for hex tag patterns `7F218201B4`, `7F2181E2`, `DEDIC`, `DECC1`, `DECA00001` on GitHub via web search | No public repositories contain captured DICA/DevAut/CVREQ certificates. |

Conclusion: as of this snapshot (2026-05), no real-device SmartCard-HSM
attestation chain (DICA + DevAut + CVREQ) is published anywhere we could
locate. The roots are public; everything below the root is per-device
and apparently never gets shared in OSS test corpora.

## What is shipped here

* `UTSRCACC100001.cvc` (441 bytes,
  sha256 `03fc6de4527c8e914eb02cd90b0beb105832562e8fd0a097d6ce047e87fe4a55`)

  The "Universal Test" Scheme Root CA, extracted verbatim from the hex
  literal in `scsh-scripts/sc-hsm/lib/smartcardhsm.js`, line 55. Same
  TR-03110 / brainpoolP256r1 / id-TA-ECDSA-SHA-256 structure as the
  bundled production root `DESRCACC100001.cvc` but with a different
  identity (`UTSRCACC100001`) and a different key pair. CardContact ship
  this alongside the production root for testing Smart Card Shell
  scripts against the test PKI; redistributable under the same terms as
  the rest of `scsh-scripts`.

  Sourced from `scsh-scripts` master branch via anonymous clone.

The associated integration test (`tests/smartcard_hsm_real.rs`)
exercises the verifier's parser and ECDSA path against this distinct,
real-but-not-from-a-physical-device CVC. It is honest smoke coverage,
NOT proof that the full 4-cert device chain works end-to-end. The
production root self-signature (which IS the same code path) is
already covered by `src/smartcard_hsm.rs::tests::srca_self_signature_verifies`.

If a real captured chain ever surfaces (Nitrokey publishing a fixture,
a research paper appendix, etc.), drop the concatenated CVCs into this
directory and add a `verify_chain` assertion — the verifier already
expects exactly that input shape.
