"""Pure-function tests of the Orion headless campaign category (target_campaign.py).

No target, no SSH, no binary: only the decisions that do not touch the machine
are exercised here. The scenario itself runs only on the target.
"""

import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import secrets
import sys
import unittest
from unittest import mock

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


SONDE = (
    "command -v systemctl >/dev/null || { echo absent; exit 0; }; "
    "systemctl is-active heliosd"
)


def sonde(etat, code=None):
    """Answer of the target to the unit probe: `is-active` exits 3 unless active."""
    if code is None:
        code = 0 if etat in ("active", "absent") else 3
    return campaign.Sortie(code, f"{etat}\n" if etat else "", "")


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
        self.assertNotIn("orion-windows", categories)
        self.assertEqual(
            categories, [c for c in campaign.CATEGORIES if c not in campaign.CATEGORIES_SUR_DEMANDE]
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


class PairParAdresseTests(unittest.TestCase):
    ALLOWED = "AAA=\t100.64.42.27/32\nBBB=\t100.64.42.28/32 fd00::7/128\n"

    def test_peer_is_found_by_its_tunnel_address(self):
        self.assertEqual(campaign.pair_par_adresse(self.ALLOWED, "100.64.42.28/32"), "BBB=")
        self.assertEqual(campaign.pair_par_adresse(self.ALLOWED, "100.64.42.28"), "BBB=")

    def test_an_unknown_address_has_no_peer(self):
        self.assertIsNone(campaign.pair_par_adresse(self.ALLOWED, "100.64.42.29/32"))


class PoigneeDepuisTests(unittest.TestCase):
    HS = "AAA=\t1700000000\nBBB=\t0\n"

    def test_handshake_after_the_mark(self):
        self.assertTrue(campaign.poignee_depuis(self.HS, "AAA=", 1700000000))
        self.assertFalse(campaign.poignee_depuis(self.HS, "AAA=", 1700000001))
        self.assertFalse(campaign.poignee_depuis(self.HS, "BBB=", 0))
        self.assertFalse(campaign.poignee_depuis(self.HS, "CCC=", 0))


class CategorieWindowsTests(unittest.TestCase):
    def test_windows_category_is_opt_in(self):
        self.assertIn("orion-windows", campaign.CATEGORIES_SUR_DEMANDE)
        self.assertIn("orion-windows", campaign.CATEGORIES)


class FauxOrionWindows:
    """Un Orion qui note l'ordre des appels ; ``refuse(nom, rang)`` fait échouer un appel."""

    def __init__(self, refuse=lambda nom, rang: False, code=0):
        self.appels = []
        self.refuse = refuse
        self.code = code
        self.delai_fermeture = None
        self.compte = {}

    def call(self, commande, timeout=30):
        nom = commande["command"]
        self.compte[nom] = self.compte.get(nom, 0) + 1
        self.appels.append(("call", nom, commande.get("name")))
        if self.refuse(nom, self.compte[nom]):
            raise campaign.EngineError("refus de test")
        return {}

    def close(self, timeout=15):
        self.appels.append(("close", timeout))
        self.delai_fermeture = timeout
        return self.code


class RestaurationProfilWindowsTests(unittest.TestCase):
    def arreter(self, orion, restaurer):
        # Pas d'orion.exe à attendre : le contrôle de sortie répond tout de suite.
        with mock.patch.object(campaign, "orion_pids", return_value=[]):
            return campaign._arreter_orion_windows(orion, True, restaurer)

    def test_previous_profile_is_restored_after_disconnect_and_before_close(self):
        orion = FauxOrionWindows()
        code, problemes = self.arreter(orion, "poste-windows")
        self.assertEqual(code, 0)
        self.assertEqual(problemes, [])
        self.assertEqual(
            orion.appels,
            [
                ("call", "disconnect", None),
                ("call", "select_profile", "poste-windows"),
                ("close", campaign.DELAI_FERMETURE_S),
            ],
        )

    def test_the_close_waits_for_the_elevated_engine_teardown(self):
        self.assertEqual(campaign.DELAI_FERMETURE_S, 75)
        orion = FauxOrionWindows()
        self.arreter(orion, None)
        self.assertEqual(orion.delai_fermeture, 75)

    def test_no_restore_without_a_previous_profile(self):
        orion = FauxOrionWindows()
        self.arreter(orion, None)
        self.assertNotIn(("call", "select_profile", "poste-windows"), orion.appels)
        self.assertEqual([a[1] for a in orion.appels if a[0] == "call"], ["disconnect"])

    def test_a_failed_restore_is_a_named_problem_and_close_still_runs(self):
        orion = FauxOrionWindows(refuse=lambda nom, rang: nom == "select_profile")
        code, problemes = self.arreter(orion, "poste-windows")
        self.assertEqual(code, 0)
        self.assertEqual(len(problemes), 1)
        self.assertIn("poste-windows", problemes[0])
        self.assertIn("non rétabli", problemes[0])
        self.assertEqual(orion.appels[-1][0], "close")


class ProfilARetablirTests(unittest.TestCase):
    def test_nothing_to_restore_without_a_previous_selection_or_when_it_is_the_same(self):
        self.assertIsNone(campaign._profil_a_retablir(None, "poste-essai-windows"))
        self.assertIsNone(campaign._profil_a_retablir("poste-essai-windows", "poste-essai-windows"))

    def test_a_different_previous_selection_is_restored(self):
        self.assertEqual(
            campaign._profil_a_retablir("poste-windows", "poste-essai-windows"), "poste-windows"
        )



class InventaireConfigTest(unittest.TestCase):
    def test_names_sealed_profiles_and_vault_error(self):
        texte = campaign._inventaire_config({
            "profiles": [{"name": "poste-windows"}], "locked": [{"name": "nomade"}],
            "vault_error": "coffre illisible",
        })
        self.assertEqual(texte, "profils : poste-windows ; scellés : nomade ; coffre : coffre illisible")

    def test_an_empty_config_says_so(self):
        self.assertEqual(campaign._inventaire_config({"profiles": [], "locked": []}), "profils : aucun")


class LancementDaemonTests(unittest.TestCase):
    """The campaign names its own instance lock: it must not run beside the unit."""

    def contexte(self, etat):
        ctx = mock.MagicMock()
        ctx.tmp = "/tmp/campaign"
        ctx.cible.repo = "/repo"
        commandes = []

        def executer(commande, **_):
            commandes.append(commande)
            if "is-active" in commande:
                return sonde(etat)
            return mock.Mock(ok="nohup" in commande, stdout="4242\n")

        ctx.cible.executer.side_effect = executer
        return ctx, commandes

    def test_a_real_launch_is_refused_while_the_service_is_active(self):
        ctx, commandes = self.contexte("active")
        with self.assertRaisesRegex(RuntimeError, "heliosd est actif"):
            campaign._lancer_daemon(ctx, {"mode": "run", "config": "n.toml"}, "/tmp/j")
        self.assertEqual(commandes, [SONDE])

    def test_a_real_launch_proceeds_when_the_service_is_inactive(self):
        ctx, _ = self.contexte("inactive")
        pid = campaign._lancer_daemon(ctx, {"mode": "run", "config": "n.toml"}, "/tmp/j")
        self.assertEqual(pid, "4242")

    def test_a_dev_launch_does_not_kill_an_active_service(self):
        ctx, commandes = self.contexte("active")
        arguments = {"mode": "run --dev", "config": "n.toml"}
        with self.assertRaisesRegex(RuntimeError, "heliosd est actif"):
            campaign._lancer_daemon(ctx, arguments, "/tmp/j")
        self.assertEqual(commandes, [SONDE])

    def test_a_dev_launch_proceeds_when_the_service_is_inactive(self):
        ctx, _ = self.contexte("inactive")
        arguments = {"mode": "run --dev", "config": "n.toml"}
        self.assertEqual(campaign._lancer_daemon(ctx, arguments, "/tmp/j"), "4242")


PKILL = "pkill -x heliosd; sleep 0.5; true"
RETRAIT = "sudo -n nft delete table inet helios"


def cible_de_retrait(*etats):
    """A target whose unit probe answers `etats` in turn, the last one for good."""
    commandes = []
    restants = list(etats)

    def executer(commande, **_):
        commandes.append(commande)
        if "is-active" in commande:
            return sonde(restants.pop(0) if len(restants) > 1 else restants[0])
        # The table is listed until it is deleted.
        if "nft list table" in commande:
            return campaign.Sortie(1 if RETRAIT in commandes else 0, "", "")
        return campaign.Sortie(0, "", "")

    cible = mock.Mock()
    cible.executer.side_effect = executer
    ctx = campaign.Contexte(
        cible=cible, branche="", prefixe_gestion="", pare_feu_autorise=True
    )
    return ctx, commandes


class ServiceDemarreEnCoursDeCampagneTests(unittest.TestCase):
    """A unit started during the campaign keeps its daemon and its table."""

    def jouer_un(self, ctx, scenario):
        registre = [("essai", "campagne", scenario)]
        with mock.patch.object(campaign, "_REGISTRE", registre):
            with contextlib.redirect_stdout(io.StringIO()):
                return campaign.jouer(ctx, ["campagne"])[0]

    def remettre(self, ctx):
        with contextlib.redirect_stdout(io.StringIO()):
            return campaign._remettre_en_etat(ctx)

    def test_the_daemons_are_not_killed_beside_a_service_that_is_not_stopped(self):
        for etat in ("active", "activating", "deactivating", ""):
            with self.subTest(etat=etat):
                ctx, commandes = cible_de_retrait(etat)
                self.assertIn("non tué", campaign._tuer_daemons(ctx))
                self.assertEqual(commandes, [SONDE])

    def test_every_stopped_state_lets_the_kill_through(self):
        for etat in ("inactive", "failed", "absent"):
            with self.subTest(etat=etat):
                ctx, commandes = cible_de_retrait(etat)
                self.assertIsNone(campaign._tuer_daemons(ctx))
                self.assertEqual(commandes, [SONDE, PKILL])

    def test_the_purge_keeps_the_table_and_fails(self):
        ctx, commandes = cible_de_retrait("active")
        etat, message = campaign._pare_feu_purge(ctx)
        self.assertIs(etat, campaign.Etat.ECHEC)
        self.assertIn("heliosd est actif", message)
        self.assertNotIn(RETRAIT, commandes)

    def test_the_purge_probes_right_before_the_removal(self):
        ctx, commandes = cible_de_retrait("inactive")
        campaign._pare_feu_purge(ctx)
        self.assertEqual(commandes[commandes.index(RETRAIT) - 1], SONDE)

    def test_the_restore_neither_kills_nor_removes(self):
        ctx, commandes = cible_de_retrait("active")
        self.assertIn("heliosd est actif", self.remettre(ctx))
        self.assertEqual(commandes, [SONDE])

    def test_the_restore_probes_again_between_the_kill_and_the_removal(self):
        ctx, commandes = cible_de_retrait("inactive", "active")
        self.assertIn("heliosd est actif", self.remettre(ctx))
        self.assertIn(PKILL, commandes)
        self.assertNotIn(RETRAIT, commandes)

    def test_a_refused_kill_fails_a_scenario_that_succeeded(self):
        def scenario(ctx):
            try:
                return campaign.Etat.OK, "tour complet"
            finally:
                campaign._tuer_daemons(ctx)

        ctx, _ = cible_de_retrait("active")
        resultat = self.jouer_un(ctx, scenario)
        self.assertIs(resultat.etat, campaign.Etat.ECHEC)
        self.assertIn("tour complet", resultat.message)
        self.assertIn("heliosd est actif", resultat.message)

    def test_a_refused_kill_does_not_mask_the_original_error(self):
        def scenario(ctx):
            try:
                raise ValueError("original failure")
            finally:
                campaign._tuer_daemons(ctx)

        ctx, _ = cible_de_retrait("active")
        resultat = self.jouer_un(ctx, scenario)
        self.assertIs(resultat.etat, campaign.Etat.ECHEC)
        self.assertIn("ValueError: original failure", resultat.message)
        self.assertIn("heliosd est actif", resultat.message)

    def test_a_refusal_is_reported_by_the_scenario_that_met_it_only(self):
        ctx, _ = cible_de_retrait("active", "inactive")
        campaign._tuer_daemons(ctx)
        resultat = self.jouer_un(ctx, lambda _: (campaign.Etat.OK, "sain"))
        self.assertIs(resultat.etat, campaign.Etat.OK)


class RefusCampagneTests(unittest.TestCase):
    """The campaign removes the `inet helios` table and kills heliosd: beside an
    active unit, it is refused as a whole, before its first effect."""

    def jouer_main(self, etat, *options, code_sonde=None):
        commandes = []

        def executer(commande, **_):
            commandes.append(commande)
            if "is-active" in commande:
                return sonde(etat, code_sonde)
            return mock.Mock(ok=True, stdout="/tmp/campaign\n")

        with mock.patch.object(campaign, "Cible") as cible, mock.patch.object(
            campaign, "jouer", return_value=[]
        ) as jouer, mock.patch.object(sys, "argv", ["target_campaign.py", *options]):
            cible.return_value.__enter__.return_value.executer.side_effect = executer
            with contextlib.redirect_stdout(io.StringIO()) as sortie:
                code = campaign.main()
        return code, commandes, jouer, sortie.getvalue()

    def assert_refused(self, *options, etat="active", code_sonde=None, raison="est actif"):
        code, commandes, jouer, sortie = self.jouer_main(
            etat, *options, code_sonde=code_sonde
        )
        self.assertNotEqual(code, 0)
        self.assertEqual(commandes, [SONDE])
        jouer.assert_not_called()
        self.assertIn(raison, sortie)

    def test_a_service_in_transition_or_in_an_unknown_state_is_refused(self):
        for etat in ("activating", "deactivating", "reloading", "maintenance"):
            with self.subTest(etat=etat):
                self.assert_refused(etat=etat, raison=f"« {etat} »")

    def test_a_probe_that_cannot_reach_the_target_is_refused(self):
        for code_sonde in (255, 124):
            with self.subTest(code=code_sonde):
                self.assert_refused(
                    etat="", code_sonde=code_sonde, raison=f"code {code_sonde}"
                )

    def test_an_empty_probe_answer_is_refused(self):
        self.assert_refused(etat="", code_sonde=0, raison="indéterminé")

    def test_a_stopped_service_warns_that_the_campaign_opens_the_host(self):
        _, _, _, sortie = self.jouer_main("inactive")
        self.assertIn("ouvre l'hôte", sortie)

    def test_the_default_campaign_is_refused_while_the_service_is_active(self):
        self.assert_refused()
        self.assert_refused("--pare-feu")

    def test_every_category_that_ends_with_the_restore_is_refused(self):
        for categorie in campaign.CATEGORIES:
            if categorie not in campaign.CATEGORIES_SUR_DEMANDE:
                with self.subTest(categorie=categorie):
                    self.assert_refused("--only", categorie)

    def test_an_on_demand_category_mixed_with_another_is_refused(self):
        self.assert_refused("--only", "orion", "--only", "preflight")

    def test_on_demand_categories_run_against_the_deployed_service(self):
        for categorie in campaign.CATEGORIES_SUR_DEMANDE:
            with self.subTest(categorie=categorie):
                code, commandes, jouer, _ = self.jouer_main("active", "--only", categorie)
                self.assertEqual(code, 0)
                jouer.assert_called_once()
                self.assertFalse(
                    any("nft" in c or "pkill" in c for c in commandes), commandes
                )

    def test_a_service_started_during_the_campaign_fails_it_and_is_left_alone(self):
        etats = ["inactive", "active"]
        commandes = []

        def executer(commande, **_):
            commandes.append(commande)
            if "is-active" in commande:
                return sonde(etats.pop(0) if len(etats) > 1 else etats[0])
            return mock.Mock(ok=True, stdout="/tmp/campaign\n")

        with mock.patch.object(campaign, "Cible") as cible, mock.patch.object(
            campaign, "jouer", return_value=[]
        ), mock.patch.object(sys, "argv", ["target_campaign.py"]):
            cible.return_value.__enter__.return_value.executer.side_effect = executer
            with contextlib.redirect_stdout(io.StringIO()) as sortie:
                code = campaign.main()
        self.assertNotEqual(code, 0)
        self.assertFalse(
            any("pkill" in c or "delete table" in c for c in commandes), commandes
        )
        self.assertIn("non retirée", sortie.getvalue())
        # The temporary directory, with its disposable keys, is still removed.
        self.assertTrue(any(c.startswith("rm -rf ") for c in commandes), commandes)

    def test_the_campaign_proceeds_without_a_running_service(self):
        # `absent` is the machine without systemd.
        for etat in ("inactive", "failed", "absent"):
            with self.subTest(etat=etat):
                code, commandes, jouer, _ = self.jouer_main(etat)
                self.assertEqual(code, 0)
                jouer.assert_called_once()
                self.assertIn("sudo -n nft delete table inet helios", commandes)


if __name__ == "__main__":
    unittest.main()
