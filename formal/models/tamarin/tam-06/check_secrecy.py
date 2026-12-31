"""Replay TAM-06 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from replay_strict import replay_all  # noqa: E402

ORION = "cle_02_orion_psk_secret"
GATEWAY = "gateway_psk_secret"
INTACT = "orion_psk_secret_client_intact"
LEMMAS = {"reach_same_psk", "reach_other_transaction_revealed",
          "reach_gateway_key_taken_afterwards", ORION, INTACT, GATEWAY}
# Mutation flags and the lemmas each one must falsify.
MUTATIONS = [
    ((), set()),
    (("SEND_SHARED",), {ORION, INTACT, GATEWAY}),
    (("NONCE_ONLY",), {ORION, INTACT, GATEWAY}),
    (("REUSE_KEM",), {ORION, INTACT, GATEWAY}),
    (("NO_CT_SIG",), {ORION, INTACT}),
    (("NO_KEM_SIG",), {GATEWAY}),
    # Without implicit rejection, only the client-intact form holds. The rule
    # reads the ciphertext, which Tamarin's derivation check reports.
    (("PREDICTABLE_REJECTION",), {ORION}),
]

if __name__ == "__main__":
    replay_all(HERE / "secrecy.spthy", LEMMAS, MUTATIONS)
