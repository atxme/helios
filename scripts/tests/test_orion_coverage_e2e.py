"""Tests of the pure parts of scripts/orion_coverage_e2e.py.

No `orion` binary is needed: the sessions are covered by `coverage.sh --e2e`
itself, the vault rule and the comparison here.
"""

import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
SPEC = importlib.util.spec_from_file_location("orion_coverage_e2e", SCRIPTS / "orion_coverage_e2e.py")
e2e = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(e2e)

COFFRE = {
    "ORION_HEADLESS_VAULT_DIR": "/coffre",
    "ORION_HEADLESS_VAULT_KEY": "/coffre.key",
    "ORION_HEADLESS_PROFILE": "poste-essai",
}


def rapport(*fichiers):
    return {"data": [{"files": [
        {"filename": nom, "summary": {"lines": {"count": total, "covered": couvertes}}}
        for nom, total, couvertes in fichiers
    ]}]}


class CoffreReelTest(unittest.TestCase):
    def test_no_variable_skips_the_real_session(self):
        self.assertIsNone(e2e.coffre_reel({}))

    def test_three_variables_give_the_vault(self):
        self.assertEqual(e2e.coffre_reel(COFFRE), ("/coffre", "/coffre.key", "poste-essai"))

    def test_a_partial_vault_is_refused_not_skipped(self):
        for absente in COFFRE:
            partiel = {nom: valeur for nom, valeur in COFFRE.items() if nom != absente}
            with self.subTest(absente=absente), self.assertRaises(e2e.SessionError):
                e2e.coffre_reel(partiel)

    def test_an_empty_variable_counts_as_absent(self):
        with self.assertRaises(e2e.SessionError):
            e2e.coffre_reel(dict(COFFRE, ORION_HEADLESS_PROFILE=""))


class FauxOrion:
    """Remplace OrionHeadless : enregistre ses arguments, rend des réponses vides."""

    def __init__(self, binaire, **coffre):
        self.binaire = binaire
        self.coffre = coffre

    def start(self):
        pass

    def call(self, command, timeout=30):
        return {}

    def wait_event(self, predicate, timeout=60):
        return {}

    def close(self, timeout=15):
        return 0


class SessionReelleTest(unittest.TestCase):
    def test_without_vault_the_binary_is_started_without_vault_arguments(self):
        faux = []

        def construire(binaire, **coffre):
            orion = FauxOrion(binaire, **coffre)
            faux.append(orion)
            return orion

        with mock.patch.object(e2e, "OrionHeadless", side_effect=construire), \
                mock.patch.object(e2e, "adaptateur_present", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            avertissements = e2e.session_reelle("/orion.exe", None, None, "poste-essai")
        self.assertEqual(avertissements, [])
        self.assertEqual(faux[0].binaire, "/orion.exe")
        self.assertEqual(faux[0].coffre, {})


class AdaptateurTest(unittest.TestCase):
    def test_the_adapter_is_looked_up_by_name(self):
        import tempfile
        with tempfile.TemporaryDirectory() as racine:
            self.assertFalse(e2e.adaptateur_present(racine))
            (Path(racine) / "orion0").mkdir()
            self.assertTrue(e2e.adaptateur_present(racine))


class ComparaisonTest(unittest.TestCase):
    def test_paths_lose_the_repository_root(self):
        fichiers = e2e.lignes_par_fichier(
            rapport(("/depot/crates/orion-core/src/a.rs", 10, 4), ("/ailleurs/lib.rs", 5, 1)), "/depot/"
        )
        self.assertEqual(fichiers, {"crates/orion-core/src/a.rs": (10, 4), "/ailleurs/lib.rs": (5, 1)})

    def test_windows_paths_lose_the_repository_root(self):
        fichiers = e2e.lignes_par_fichier(
            rapport(("C:\\Users\\X\\q\\crates\\orion-core\\src\\a.rs", 10, 4),), "c:\\Users\\X\\q"
        )
        self.assertEqual(fichiers, {"crates/orion-core/src/a.rs": (10, 4)})

    def test_groups(self):
        self.assertEqual(e2e.groupe("crates/orion-core/src/a.rs"), "crates/orion-core")
        self.assertEqual(e2e.groupe("apps/orion/src-tauri/src/main.rs"), "apps/orion/src-tauri")
        self.assertEqual(e2e.groupe("crates/aether/src/random.rs"), "crates/aether")
        self.assertEqual(e2e.groupe("/registry/src/serde/lib.rs"), "autre")

    def test_a_file_missing_from_a_report_counts_as_uncovered(self):
        lignes = e2e.comparer({}, {"b.rs": (8, 8)}, {"a.rs": (10, 6), "b.rs": (8, 8)})
        self.assertEqual(lignes, [("a.rs", 10, 0, 0, 6), ("b.rs", 8, 0, 8, 8)])

    def test_table_ranks_what_only_the_sessions_reach(self):
        lignes = [
            ("crates/orion-core/src/a.rs", 100, 80, 10, 90),
            ("crates/orion-core/src/b.rs", 50, 10, 40, 45),
            ("crates/orion-engine/src/c.rs", 20, 20, 5, 20),
        ]
        texte = e2e.tableau(lignes)
        groupes = [ligne.split()[0] for ligne in texte.splitlines()[1:3]]
        self.assertEqual(groupes, ["crates/orion-core", "crates/orion-engine"])
        self.assertIn(" 150 ", texte.splitlines()[1])
        self.assertEqual(texte.splitlines()[1].split()[-1], "45")
        fichiers = texte.split("Fichiers que seules les sessions atteignent le plus :\n")[1].splitlines()
        self.assertEqual([f.split()[0] for f in fichiers], ["crates/orion-core/src/b.rs", "crates/orion-core/src/a.rs"])
        self.assertIn("(+35)", fichiers[0])

    def test_table_without_gain_has_no_file_list(self):
        texte = e2e.tableau([("a.rs", 10, 5, 5, 5)])
        self.assertNotIn("Fichiers", texte)

    def test_an_empty_file_has_no_percentage(self):
        self.assertIn("-", e2e.tableau([("crates/x/src/vide.rs", 0, 0, 0, 0)]).splitlines()[1])


if __name__ == "__main__":
    unittest.main()
