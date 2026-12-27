"""Checks that the engineering documentation agrees, and that each rule can fail."""

import importlib.util
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "engineering_docs.py"
SPEC = importlib.util.spec_from_file_location("engineering_docs", SCRIPT)
engineering_docs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(engineering_docs)

REPOSITORY = Path(__file__).resolve().parents[2]


class EngineeringDocsTest(unittest.TestCase):
    def after(self, name, pattern, replacement):
        """The findings once the first match of `pattern` in `name` is replaced."""
        documents = engineering_docs.load(REPOSITORY)
        changed, count = re.subn(pattern, replacement, documents[name], count=1, flags=re.MULTILINE)
        self.assertEqual(count, 1, f"{pattern} is not in {name}")
        documents[name] = changed
        return "\n".join(engineering_docs.findings(REPOSITORY, documents=documents))

    def test_the_repository_documentation_agrees(self):
        self.assertEqual(engineering_docs.findings(REPOSITORY), [])

    def test_a_requirement_defined_twice_is_reported(self):
        found = self.after("SRS.md", r"^(\| SRS-TUN-001 .*)$", r"\1\n\1")
        self.assertIn("SRS-TUN-001: defined 2 times", found)

    def test_an_unknown_reference_and_a_broken_link_are_reported(self):
        self.assertIn("unknown identifier PAR-999", self.after("SDD.md", r"PAR-07", "PAR-999"))
        self.assertIn("broken link SDDX.md", self.after("SRS.md", r"\(SyRS\.md", "(SDDX.md"))
        self.assertIn("unknown anchor", self.after("SRS.md", r"SyRS\.md#[^)]*", "SyRS.md#absent"))

    def test_a_requirement_needs_one_obligation_and_a_criterion(self):
        found = self.after("SRS.md", r"^(\| SRS-TUN-002 \| .*?) \|", r"\1 Elle doit aussi durer. |")
        self.assertIn("SRS-TUN-002: a requirement states exactly one obligation", found)
        found = self.after("SRS.md", r"^(\| SRS-TUN-002 \| .*? \|) .*? \|", r"\1  |")
        self.assertIn("SRS-TUN-002: no acceptance criterion", found)

    def test_a_requirement_needs_one_principal_parent(self):
        found = self.after("SyRS.md", r"OPS-004, OPS-005 \|", "OPS-004 |")
        self.assertIn("SRS-OPS-005: 0 principal parents", found)

    def test_a_missing_matrix_row_is_reported(self):
        self.assertIn("SRS-TUN-001: present in only one", self.after("RTM.md", r"^\| SRS-TUN-001 .*\n", ""))

    def test_a_cited_test_must_exist_in_its_file(self):
        found = self.after("RTM.md", r"state\.rs::only_up_allows_traffic", "state.rs::only_down_allows_traffic")
        self.assertIn("SRS-TUN-003: no test crates/aether/src/state.rs::only_down_allows_traffic", found)

    def test_a_cited_function_must_be_a_test(self):
        found = self.after("RTM.md", r"state\.rs::only_up_allows_traffic", "state.rs::traffic_allowed")
        self.assertIn("SRS-TUN-003: no test crates/aether/src/state.rs::traffic_allowed", found)
        source = "#[tokio::test]\n#[ignore]\nasync fn real() {\n}\nfn helper() {\n}\n"
        self.assertTrue(engineering_docs.is_test(source, "real"))
        self.assertFalse(engineering_docs.is_test(source, "helper"))

    def test_every_documented_family_is_looked_up(self):
        for identifier in ("ICD-999", "CRY-KEY-999", "SEC-BIEN-999", "SEC-NOUVEAU-01",
                           "SRS-PSK-999", "PSK-999", "MEC-99", "CMP-99"):
            found = self.after("SDD.md", r"PAR-07", identifier)
            self.assertIn(f"unknown identifier {identifier}", found)

    def test_a_duplicated_matrix_row_is_reported(self):
        found = self.after("RTM.md", r"^(\| SRS-TUN-001 .*)$", r"\1\n\1")
        self.assertIn("SRS-TUN-001: 2 rows in RTM", found)

    def test_a_system_test_verifies_the_requirement_of_its_number(self):
        found = self.after("VTP.md", r"^\| VTP-SYS-12 \| SYS-12 \|", "| VTP-SYS-12 | SYS-13 |")
        self.assertIn("VTP-SYS-12: verifies SYS-13", found)

    def test_an_open_discrepancy_must_show_in_the_verdict(self):
        # A row of its own: there may be no open discrepancy left.
        found = self.after("ECARTS.md", r"^(\| ID \| Priorité \|.*\n\| --- .*\|)$",
                           r"\1\n| ECA-01 | P2 | essai | SRS-TUN-002 | aucune | à décider |")
        self.assertIn("SRS-TUN-002: open discrepancies ['ECA-01'], verdict «", found)

    def test_a_verdict_may_not_exceed_its_coverage(self):
        found = self.after("RTM.md", r"^(\| SRS-TUN-002 .*) \| [^|]+ \| [^|]+ \|$",
                           r"\1 | non relue | vérifiée |")
        self.assertIn("SRS-TUN-002: verdict «vérifiée» instead of «à relire»", found)

    def test_a_published_total_must_be_the_real_one(self):
        for name in ("RTM.md", "VTR.md"):
            found = self.after(name, r"^\| vérifiée \| \d+ \|$", "| vérifiée | 999 |")
            self.assertIn(f"{name}: «vérifiée» published 999", found)

    def test_a_system_requirement_needs_a_system_test(self):
        found = self.after("VTP.md", r"^\| VTP-SYS-15 .*\n", "")
        self.assertIn("SYS-15: no system test", found)

    def test_an_identifier_may_not_disappear(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docs = root / engineering_docs.DOCS
            docs.mkdir(parents=True)
            (docs / "SDD.md").write_text("### SDD-MEC-01 — A\n\n### SDD-MEC-02 — B\n")
            git = ["git", "-C", directory, "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            for command in (["init", "-q"], ["add", "."], ["commit", "-qm", "docs"]):
                subprocess.run(git + command, check=True)
            documents = {"SDD.md": "### SDD-MEC-01 — A\n"}
            defined = engineering_docs.definitions(documents)
            self.assertEqual(
                list(engineering_docs.check_kept(root, "HEAD", defined, documents)),
                ["SDD-MEC-02: defined by HEAD, now missing"],
            )
            self.assertIn("--base absent", next(
                engineering_docs.check_kept(root, "absent", defined, documents)))


if __name__ == "__main__":
    unittest.main()
