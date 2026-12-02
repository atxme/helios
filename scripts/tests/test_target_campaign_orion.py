"""Pure-function tests of the Orion headless campaign category (target_campaign.py).

No target, no SSH, no binary: only the decisions that do not touch the machine
are exercised here. The scenario itself runs only on the target.
"""

import hashlib
import importlib.util
from pathlib import Path
import secrets
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "target_campaign.py"
# target_campaign imports its sibling orion_headless, as when run from scripts/.
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("target_campaign", SCRIPT)
campaign = importlib.util.module_from_spec(SPEC)
# Registered first: the dataclasses of the module look their module up by name.
sys.modules["target_campaign"] = campaign
SPEC.loader.exec_module(campaign)

PAIR = "cle-publique-de-la-passerelle-test="
AUTRE_PAIR = "autre-pair-de-test-aaaaaaaaaaaaaaaaaaaaa="
# Fake secret, generated per run: it must never appear in any output.
PSK = "PSK-DE-TEST-" + secrets.token_hex(16)


class EmpreintePskTests(unittest.TestCase):
    def test_returns_the_sha256_of_the_psk_of_the_matching_peer(self):
        sortie = f"{AUTRE_PAIR}\tautre-psk\n{PAIR}\t{PSK}\n"
        self.assertEqual(
            campaign.empreinte_psk(sortie, PAIR),
            hashlib.sha256(PSK.encode()).hexdigest(),
        )

    def test_the_fingerprint_never_contains_the_psk(self):
        empreinte = campaign.empreinte_psk(f"{PAIR}\t{PSK}\n", PAIR)
        self.assertRegex(empreinte, r"^[0-9a-f]{64}$")
        self.assertNotIn(PSK, empreinte)

    def test_empty_slot_gives_none(self):
        self.assertIsNone(campaign.empreinte_psk(f"{PAIR}\t(none)\n", PAIR))

    def test_absent_peer_gives_none(self):
        self.assertIsNone(campaign.empreinte_psk(f"{AUTRE_PAIR}\t{PSK}\n", PAIR))

    def test_empty_output_gives_none(self):
        self.assertIsNone(campaign.empreinte_psk("", PAIR))


class VerdictProtectionTests(unittest.TestCase):
    def test_ml_kem_is_ok(self):
        verdict = campaign.verdict_protection({"type": "protection", "psk": "ml_kem"})
        self.assertIs(verdict, campaign.Etat.OK)

    def test_static_is_a_failure(self):
        verdict = campaign.verdict_protection({"type": "protection", "psk": "static"})
        self.assertIs(verdict, campaign.Etat.ECHEC)

    def test_none_is_a_failure(self):
        verdict = campaign.verdict_protection({"type": "protection", "psk": "none"})
        self.assertIs(verdict, campaign.Etat.ECHEC)

    def test_unknown_or_missing_kind_fails_closed(self):
        self.assertIs(
            campaign.verdict_protection({"type": "protection", "psk": "inconnu"}),
            campaign.Etat.ECHEC,
        )
        self.assertIs(
            campaign.verdict_protection({"type": "protection"}), campaign.Etat.ECHEC
        )


class CategoriesTests(unittest.TestCase):
    def test_orion_is_a_known_category(self):
        self.assertIn("orion", campaign.CATEGORIES)

    def test_default_run_leaves_orion_out(self):
        categories = campaign.categories_demandees(None)
        self.assertNotIn("orion", categories)
        self.assertEqual(
            categories, [c for c in campaign.CATEGORIES if c != "orion"]
        )

    def test_only_orion_selects_it_alone(self):
        self.assertEqual(campaign.categories_demandees(["orion"]), ["orion"])

    def test_explicit_only_is_kept_as_given(self):
        self.assertEqual(
            campaign.categories_demandees(["preflight", "tunnel"]),
            ["preflight", "tunnel"],
        )


class VariablesManquantesTests(unittest.TestCase):
    COMPLET = {
        "ORION_HEADLESS_VAULT_DIR": "/d",
        "ORION_HEADLESS_VAULT_KEY": "/k",
        "ORION_HEADLESS_PROFILE": "poste",
    }

    def test_all_present_gives_nothing_missing(self):
        self.assertEqual(campaign.variables_manquantes(self.COMPLET), [])

    def test_each_missing_variable_is_named(self):
        for nom in self.COMPLET:
            env = {k: v for k, v in self.COMPLET.items() if k != nom}
            self.assertEqual(campaign.variables_manquantes(env), [nom])

    def test_empty_value_counts_as_missing(self):
        env = dict(self.COMPLET, ORION_HEADLESS_PROFILE="")
        self.assertEqual(campaign.variables_manquantes(env), ["ORION_HEADLESS_PROFILE"])


class RefusSudoTests(unittest.TestCase):
    def test_sudo_refusals_are_recognised(self):
        self.assertTrue(campaign.refus_sudo("sudo: a password is required\n"))
        self.assertTrue(campaign.refus_sudo("Sorry, user x is not allowed to execute"))
        self.assertTrue(campaign.refus_sudo("User x may not run sudo on host"))
        self.assertTrue(campaign.refus_sudo("SUDO: A PASSWORD IS REQUIRED"))

    def test_real_errors_are_not_refusals(self):
        self.assertFalse(campaign.refus_sudo("Unable to find device orion0"))
        self.assertFalse(campaign.refus_sudo(""))

    def test_first_line_skips_blank_lines(self):
        self.assertEqual(campaign.premiere_ligne("\n  \nvoilà\nensuite"), "voilà")
        self.assertEqual(campaign.premiere_ligne(""), "(aucune sortie d'erreur)")


class RegistreTests(unittest.TestCase):
    def test_the_old_out_of_reach_psk_scenario_is_gone_from_campagne(self):
        noms = [nom for nom, categorie, _ in campaign._REGISTRE if categorie == "campagne"]
        self.assertFalse([nom for nom in noms if "PSK" in nom])

    def test_the_orion_category_carries_the_psk_slot_scenario(self):
        noms = [nom for nom, categorie, _ in campaign._REGISTRE if categorie == "orion"]
        self.assertEqual(noms, ["PSK réellement posé dans le slot WireGuard, client Orion et gateway"])


if __name__ == "__main__":
    unittest.main()
