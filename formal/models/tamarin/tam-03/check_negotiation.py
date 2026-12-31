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
LEMMAS = {"reach_agreement", "reach_disclosed_gateway_forgery",
          "reach_response_for_a_request_never_accepted", SIGNER, BEFORE,
          FIELDS, CHOSEN, ONCE, RESPONSE, ONE, PSK}
# Mutation flags and the lemmas each one must falsify.
MUTATIONS = [
    ((), set()),
    (("NO_CHAL_SIG",), {FIELDS, ONCE, PSK}),
    (("NO_KEM_SIG",), {FIELDS, PSK, BEFORE}),
    (("NO_TARGET_SIG",), {CHOSEN}),
    (("NO_TARGET_CHECK",), {CHOSEN}),
    (("NO_CT_SIG",), {RESPONSE, PSK}),
    (("NO_RESPONSE_SIG",), {RESPONSE, PSK, BEFORE}),
    (("REUSE_CHALLENGE",), {ONCE, PSK}),
    (("KEEPS_TRANSACTION",), {ONE}),
    (("NO_TS_SIG",), {FIELDS, PSK, BEFORE}),
    (("NO_NG_SIG",), {RESPONSE, PSK}),
]

if __name__ == "__main__":
    replay_all(HERE / "negotiation.spthy", LEMMAS, MUTATIONS)
