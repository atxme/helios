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
import orion_windows as ow  # noqa: E402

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
        if command.get("command") == "get_config":
            return {"reply": "config", "value": {"profiles": [], "selected": None}}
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


class FauxSession:
    """Orion simulé pour session_reelle : évènements servis dans l'ordre, appels notés."""

    def __init__(self, selection="poste-windows", refuse=lambda nom, rang: False,
                 premier_muet=False, sans_renouvellement=False):
        self.selection = selection
        self.refuse = refuse
        self.premier_muet = premier_muet
        self.evenements = [
            {"type": "state_changed", "state": "up"},
            {"type": "protection", "psk": "ml_kem"},
        ]
        if not sans_renouvellement:
            self.evenements.append({"type": "renewal", "in_flight": False})
        self.appels = []
        self.compte = {}
        self.delai_fermeture = None

    def start(self):
        pass

    def call(self, commande, timeout=30):
        nom = commande["command"]
        self.compte[nom] = self.compte.get(nom, 0) + 1
        self.appels.append((nom, commande.get("name")))
        if self.premier_muet and len(self.appels) == 1:
            raise TimeoutError("pas de réponse")
        if self.refuse(nom, self.compte[nom]):
            raise e2e.EngineError("refus de test")
        if nom == "get_config":
            return {"reply": "config", "value": {"profiles": [], "selected": self.selection}}
        return {}

    def wait_event(self, predicate, timeout=60):
        for index, evenement in enumerate(self.evenements):
            if predicate(evenement):
                return self.evenements.pop(index)
        raise TimeoutError("aucun événement attendu")

    def close(self, timeout=15):
        self.delai_fermeture = timeout
        self.appels.append(("close", timeout))
        return 0


class SessionReelleTests(unittest.TestCase):
    PROFIL = "poste-essai-windows"

    def jouer(self, faux, dossier=None):
        sortie = io.StringIO()
        with mock.patch.object(e2e, "OrionHeadless", return_value=faux), \
                mock.patch.object(e2e, "adaptateur_present", return_value=False), \
                contextlib.redirect_stdout(sortie):
            return e2e.session_reelle("/bin/orion", dossier, "/cle" if dossier else None, self.PROFIL)

    def test_windows_restores_the_previous_profile_after_disconnect_and_before_close(self):
        faux = FauxSession(selection="poste-windows")
        self.assertEqual(self.jouer(faux), [])
        fin = faux.appels[-3:]
        self.assertEqual(
            fin,
            [("disconnect", None), ("select_profile", "poste-windows"), ("close", 75)],
        )
        self.assertEqual(faux.appels[0], ("get_config", None))

    def test_windows_first_call_names_the_uac_when_the_engine_never_answers(self):
        faux = FauxSession(premier_muet=True)
        with self.assertRaises(ow.QualifError) as raised:
            self.jouer(faux)
        self.assertIn("accord UAC non donné", str(raised.exception))

    def test_a_failed_restore_is_a_warning_and_close_still_runs(self):
        faux = FauxSession(selection="poste-windows", refuse=lambda nom, rang: nom == "select_profile" and rang == 2)
        avertissements = self.jouer(faux)
        self.assertEqual(len(avertissements), 1)
        self.assertIn("poste-windows", avertissements[0])
        self.assertEqual(faux.appels[-1], ("close", 75))

    def test_no_restore_when_the_previous_profile_is_the_test_profile(self):
        faux = FauxSession(selection=self.PROFIL)
        self.jouer(faux)
        self.assertEqual(sum(1 for nom, _ in faux.appels if nom == "select_profile"), 1)

    def test_linux_vault_session_keeps_its_selection_and_its_close_delay(self):
        faux = FauxSession()
        self.jouer(faux, dossier="/coffre")
        self.assertEqual(sum(1 for nom, _ in faux.appels if nom == "select_profile"), 1)
        self.assertEqual(faux.delai_fermeture, 15)

    def test_renewal_timeout_is_neutral_on_windows_and_names_the_mtu_on_linux(self):
        for dossier, mtu_attendue in [(None, False), ("/coffre", True)]:
            with self.subTest(dossier=dossier):
                faux = FauxSession(sans_renouvellement=True)
                avertissements = self.jouer(faux, dossier=dossier)
                self.assertEqual(len(avertissements), 1)
                self.assertIn("renouvellement sans réponse en 120 s", avertissements[0])
                self.assertEqual("MTU" in avertissements[0], mtu_attendue)



class LecturesTunnelTest(unittest.TestCase):
    ECRITURES = {
        "save_profile", "delete_profile", "make_nomad", "make_service", "change_passphrase",
        "select_profile", "begin_enrollment", "discard_pending_enrollment", "run_certificate_action",
        "resume_certificate_recovery", "submit_certificate_approval", "allow_unencrypted_volume",
        "adopt_preshared_key", "connect", "disconnect", "renew_psk", "shutdown",
    }

    class Faux:
        def __init__(self):
            self.commandes = []

        def call(self, commande, timeout=30):
            self.commandes.append(commande)
            if commande["command"] == "get_config":
                vue = {"name": "essai", "endpoint": "e:1", "peer_public_key": "k", "allowed_ips": "100.64.0.1/32",
                       "persistent_keepalive": 25, "address": "100.96.231.40/32", "locked_reason": "x"}
                return {"reply": "config", "value": {"profiles": [vue], "selected": "essai"}}
            if commande["command"] == "adopt_private_key":
                raise e2e.EngineError("clé refusée")
            return {}

    def test_only_reads_validations_and_refusals_reach_the_engine(self):
        faux = self.Faux()
        e2e._lectures_tunnel(faux, "essai")
        noms = [c["command"] for c in faux.commandes]
        self.assertFalse(self.ECRITURES.intersection(noms), noms)
        self.assertIn("validate_profile", noms)
        self.assertEqual(noms.count("discard_staged_key"), 2)
        self.assertLess(noms.index("generate_private_key"), noms.index("discard_staged_key"))

    def test_the_draft_keeps_only_draft_fields(self):
        faux = self.Faux()
        e2e._lectures_tunnel(faux, "essai")
        brouillon = next(c["draft"] for c in faux.commandes if c["command"] == "validate_profile")
        self.assertNotIn("locked_reason", brouillon)
        self.assertEqual(brouillon["allowed_ips"], "100.64.0.1/32")



class EcrituresEssaiTest(unittest.TestCase):
    class Faux:
        def __init__(self, echoue=(), survit=False):
            self.commandes, self.echoue, self.survit, self.profils = [], set(echoue), survit, ["essai"]

        def call(self, commande, timeout=30):
            self.commandes.append(commande)
            nom = commande["command"]
            if nom in self.echoue:
                raise e2e.EngineError(f"{nom} refusée")
            if nom == "save_profile":
                self.profils.append(commande["draft"]["name"])
            if nom == "delete_profile" and not self.survit and commande["name"] in self.profils:
                self.profils.remove(commande["name"])
            if nom == "get_config":
                vues = [{"name": n, "endpoint": "e:1", "peer_public_key": "k"} for n in self.profils]
                return {"reply": "config", "value": {"profiles": vues}}
            return {}

    def test_renews_the_test_profile_and_deletes_the_disposable_one(self):
        faux, avertissements = self.Faux(), []
        e2e._ecritures_essai(faux, "essai", avertissements)
        renew = [c for c in faux.commandes if c["command"] == "run_certificate_action"]
        self.assertEqual(renew, [{"command": "run_certificate_action", "name": "essai", "action": "renew_now"}])
        supprimes = [c["name"] for c in faux.commandes if c["command"] == "delete_profile"]
        self.assertEqual(len(supprimes), 1)
        self.assertTrue(supprimes[0].startswith("essai-couverture-"))
        self.assertEqual(faux.profils, ["essai"])
        self.assertEqual(avertissements, [])

    def test_the_disposable_profile_is_deleted_even_when_a_step_fails(self):
        faux = self.Faux(echoue={"ssh_command", "save_profile"})
        e2e._ecritures_essai(faux, "essai", [])
        self.assertIn("delete_profile", [c["command"] for c in faux.commandes])

    def test_a_surviving_disposable_profile_is_reported(self):
        avertissements = []
        e2e._ecritures_essai(self.Faux(survit=True), "essai", avertissements)
        self.assertEqual(len(avertissements), 1)
        self.assertIn("encore présent", avertissements[0])

    def test_the_draft_uses_the_staged_key_and_no_gateway_address(self):
        brouillon = e2e.profil_jetable({"endpoint": "e:1", "peer_public_key": "k"}, "essai-couverture-1")
        self.assertTrue(brouillon["useStagedKey"])
        self.assertEqual(brouillon["address"], e2e.ADRESSE_JETABLE)
        self.assertIsNone(brouillon["key_negotiation"])


if __name__ == "__main__":
    unittest.main()
