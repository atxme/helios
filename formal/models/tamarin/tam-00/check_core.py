"""Replay TAM-00 and retain the complete Tamarin proof output outside Git."""

from pathlib import Path
from tempfile import mkdtemp

from replay import replay


HERE = Path(__file__).resolve().parent
PRIMITIVES = {
    "honest_secret_private", "kem_round_trip", "static_reachable", "static_key_private",
    "signature_round_trip", "signed_message_bound", "different_targets_reachable", "target_bound",
}
CHANNEL = {"reachable_both_directions", "reachable_loss", "origin", "confidential_probe"}
EXCHANGE = {"matching_derivations", "fixture_agreement"}


if __name__ == "__main__":
    logs = Path(mkdtemp(prefix="helios-tam-00-"))
    print(f"Proof logs: {logs}", flush=True)
    for model, flags, expected, negative in [
        ("primitives", (), PRIMITIVES, set()),
        ("primitives", ("DISCLOSE",), PRIMITIVES, {"honest_secret_private"}),
        ("channel", (), CHANNEL, set()),
        ("channel", ("CLIENT",), CHANNEL | {"client_access"}, set()),
        ("channel", ("SERVER",), CHANNEL | {"server_access"}, set()),
        ("channel", ("INJECT",), CHANNEL, {"origin"}),
        ("exchange", (), EXCHANGE, set()),
        ("possession", (), {"matching_tags", "honest_tags_agree"}, set()),
    ]:
        replay(HERE / f"{model}.spthy", flags, expected, negative, logs)
