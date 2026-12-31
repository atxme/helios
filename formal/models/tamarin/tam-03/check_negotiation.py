"""Replay TAM-03 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_strict import replay_all  # noqa: E402

FIELDS = "aut_01_request_fields"
CHOSEN = "aut_01_p09_chosen_gateway"
ONCE = "aut_01_p08_accepted_once"
RESPONSE = "aut_01_response_fields"
ONE = "aut_01_p18_one_response"
PSK = "cle_01_p01_same_psk"
SIGNER = "aut_01_p17_targeted_signer"
BEFORE = "aut_01_p22_accepted_before"
ASKED = "aut_01_response_mode_requested"
COMMIT = "ide_01_p11_commit_signed"
LEMMAS = {"reach_agreement", "reach_commit_verified", "reach_disclosed_gateway_forgery",
          "reach_response_for_a_request_never_accepted", SIGNER, BEFORE, ASKED, COMMIT,
          FIELDS, CHOSEN, ONCE, RESPONSE, ONE, PSK}
# Mutation flags and the lemmas each one must falsify.
MUTATIONS = [
    ((), set()),
    (("NO_CHAL_SIG",), {FIELDS, ONCE, PSK}),
    (("NO_KEM_SIG",), {FIELDS, PSK, BEFORE}),
    (("NO_TARGET_SIG",), {CHOSEN}),
    (("NO_TARGET_CHECK",), {CHOSEN}),
    (("NO_TS_SIG",), {FIELDS, PSK, BEFORE}),
    (("NO_MODE_SIG",), {FIELDS}),
    (("NO_CERT_SIG",), {FIELDS, BEFORE}),
    (("NO_CT_SIG",), {RESPONSE, PSK}),
    (("NO_NG_SIG",), {RESPONSE, PSK}),
    (("NO_RMODE_SIG",), {RESPONSE}),
    (("NO_TIMEOUTS_SIG",), {RESPONSE}),
    (("NO_WG_SIG",), {RESPONSE, BEFORE, COMMIT}),
    (("NO_COMMIT_SIG",), {COMMIT}),
    (("NO_RESPONSE_SIG",), {RESPONSE, PSK, BEFORE, COMMIT}),
    # With the client's key intact the signature alone protects the mode; with
    # it disclosed only the client's comparison does.
    (("NO_MODE_CHECK",), {ASKED}),
    (("NO_RMODE_SIG", "NO_MODE_CHECK"), {RESPONSE, BEFORE, ASKED}),
    (("REUSE_CHALLENGE",), {ONCE, PSK}),
    (("KEEPS_TRANSACTION",), {ONE}),
]

if __name__ == "__main__":
    replay_all(HERE / "negotiation.spthy", LEMMAS, MUTATIONS)
