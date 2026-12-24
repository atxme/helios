#!/usr/bin/env python3
"""Checks that the documents of docs/engineering agree with each other and with the code.

Every rule is about form: an identifier is defined once, a requirement has one
obligation, a criterion, a parent and a matrix row, a cited test exists, an open
discrepancy shows in the verdict, a published count is the real one. Whether a
test proves its requirement stays a human decision.

With --base REF, an identifier that REF defines may not disappear.
Exit status 1 lists every finding.
"""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

DOCS = "docs/engineering"
METHODS = {"T", "C", "I", "A", "P"}
DEFINERS = {"SRS": "SRS.md", "PAR": "SRS.md", "SYS": "SyRS.md", "ECA": "ECARTS.md"}
VERDICTS = ("vérifiée", "à jouer sur cible", "à inspecter", "à relire", "partielle",
            "non vérifiée", "non conforme")

# A family is a document prefix with any sub-family, so that a new or a mistyped
# sub-family is looked up too. The second line holds the families that are cited
# without their document: PSK-013 for SRS-PSK-013, MEC-12 for SDD-MEC-12.
PREFIXES = ("SRS|SDD|SAD|SEC|SYRS|SYS|VTP|VTR|PERF|CRY|ICD|UC|ECA|PAR"
            "|TUN|FW|NET|NEG|PSK|ADM|PKI|TPM|UPD|API|ORI|OPS|ETA|SEQ|DON|MEC|LIM|CTX|CMP|PRO|DEF")
IDENTIFIER = rf"(?:{PREFIXES})(?:-[A-Z]+)?-\d+"
OMITTED = ("SRS-", "SDD-", "SAD-")
DEFINITION = re.compile(rf"^(?:\| |#+ )({IDENTIFIER})\b", re.MULTILINE)
REFERENCE = re.compile(rf"(?<![\w-])({IDENTIFIER})\b")
OBLIGATION = re.compile(r"\bdoi(?:t|vent)\b")
LINK = re.compile(r"\]\(([^)\s]+)\)")
TEST = re.compile(r"`([\w./-]+\.rs)::(\w+)`")


def without_code_blocks(text):
    return re.sub(r"^```.*?^```$", "", text, flags=re.DOTALL | re.MULTILINE)


def rows(text, prefix):
    """The cells of every table row whose first cell starts with `prefix`."""
    found = []
    for line in text.splitlines():
        if line.startswith(f"| {prefix}"):
            found.append([cell.strip() for cell in line.strip().strip("|").split(" | ")])
    return found


def section(text, title):
    """The body of the first section whose heading contains `title`."""
    match = re.search(rf"^(#+) [^\n]*{re.escape(title)}[^\n]*\n", text, re.MULTILINE)
    if not match:
        return ""
    rest = text[match.end():]
    end = re.search(rf"^#{{1,{len(match[1])}}} ", rest, re.MULTILINE)
    return rest[:end.start()] if end else rest


def anchor(heading):
    heading = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    heading = heading.replace("`", "").replace("*", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", heading).replace(" ", "-")


def anchors(text):
    found, seen = set(), Counter()
    for heading in re.findall(r"^#+ (.*)$", without_code_blocks(text), re.MULTILINE):
        name = anchor(heading)
        found.add(f"{name}-{seen[name]}" if seen[name] else name)
        seen[name] += 1
    return found


def expand(cell):
    """Expands «A-001 à A-003, B-002» into its identifiers."""
    found = []
    for part in (part.strip() for part in cell.split(",")):
        span = re.fullmatch(r"([A-Z]+)-(\d{3}) à \1-(\d{3})", part)
        if span:
            found += [f"{span[1]}-{n:03d}" for n in range(int(span[2]), int(span[3]) + 1)]
        elif part and part != "—":
            found.append(part)
    return found


def definitions(documents):
    """{identifier: documents that define it}, one entry per defining line."""
    found = {}
    for name, text in documents.items():
        for identifier in DEFINITION.findall(text):
            family = identifier.split("-")[0]
            # Only the owning document defines these: elsewhere the first cell is a
            # reference. Two tables of ECARTS and of CONOPS share their first column.
            if name != DEFINERS.get(family, name) or name == "README.md":
                continue
            if family in ("ECA", "UC") and identifier in found:
                continue
            found.setdefault(identifier, []).append(name)
    return found


def check_references(root, documents, defined):
    for identifier, owners in defined.items():
        if len(owners) > 1:
            yield f"{identifier}: defined {len(owners)} times ({', '.join(owners)})"
    # REPRISE keeps the contradictions between former documents, under the same prefix.
    known = set(defined) | {row[0] for row in rows(documents.get("REPRISE.md", ""), "ECA-")}
    for name, text in documents.items():
        if name == "README.md":
            continue
        for identifier in sorted(set(REFERENCE.findall(text)) - known):
            if any(prefix + identifier in known for prefix in OMITTED):
                continue
            yield f"{name}: unknown identifier {identifier}"
    base = root / DOCS
    for name, text in documents.items():
        for target in LINK.findall(text):
            if re.match(r"[a-z]+:", target):
                continue
            path, _, fragment = target.partition("#")
            file = (base / path).resolve() if path else base / name
            if not file.exists():
                yield f"{name}: broken link {target}"
            elif fragment and file.suffix == ".md":
                if fragment not in anchors(file.read_text(encoding="utf-8")):
                    yield f"{name}: unknown anchor {target}"


def check_tables(documents):
    for name, text in documents.items():
        width = None
        for line in text.splitlines():
            if not line.startswith("|"):
                width = None
                continue
            columns = re.sub(r"`[^`]*`", "", line).count("|")
            if width is not None and columns != width:
                yield f"{name}: table row with {columns - 1} columns instead of {width - 1}: {line[:60]}"
            width = width or columns


def requirements(documents):
    """{identifier without prefix: (statement, criterion, source, methods)}."""
    return {row[0][4:]: tuple(row[1:]) for row in rows(documents["SRS.md"], "SRS-")}


def check_requirements(documents):
    for identifier, cells in requirements(documents).items():
        if len(cells) != 4:
            yield f"SRS-{identifier}: {len(cells) + 1} cells instead of 5"
            continue
        statement, criterion, source, methods = cells
        if len(OBLIGATION.findall(statement)) != 1:
            yield f"SRS-{identifier}: a requirement states exactly one obligation"
        if not criterion:
            yield f"SRS-{identifier}: no acceptance criterion"
        elif OBLIGATION.search(criterion):
            yield f"SRS-{identifier}: the criterion states an obligation of its own"
        if not source:
            yield f"SRS-{identifier}: no source"
        if not methods or not set(methods.split()) <= METHODS:
            yield f"SRS-{identifier}: unknown verification method «{methods}»"


def check_parents(documents, known):
    parents = Counter()
    for row in rows(documents["SyRS.md"], "SYS-"):
        if len(row) != 5:
            continue
        system, statement, _, carried, helped = row
        if len(OBLIGATION.findall(statement)) != 1:
            yield f"{system}: a requirement states exactly one obligation"
        carried, helped = expand(carried), expand(helped)
        parents.update(carried)
        for identifier in carried + helped:
            if identifier not in known:
                yield f"{system}: unknown requirement {identifier}"
        for identifier in set(carried) & set(helped):
            yield f"{system}: {identifier} is both carried and contributing"
    for identifier in known:
        if parents[identifier] != 1:
            yield f"SRS-{identifier}: {parents[identifier]} principal parents instead of 1"


def check_system_tests(documents):
    """Each system requirement has the one system test that bears its number."""
    systems = {row[0] for row in rows(documents["SyRS.md"], "SYS-") if len(row) == 5}
    tests = {row[0]: row[1] for row in rows(documents["VTP.md"], "VTP-SYS-")}
    for system in sorted(systems - {test[4:] for test in tests}):
        yield f"{system}: no system test in VTP"
    for test, system in tests.items():
        if test != f"VTP-{system}":
            yield f"{test}: verifies {system}"
        elif system not in systems:
            yield f"{test}: unknown requirement {system}"


def is_test(source, name):
    """Whether a function called `name` carries a test attribute."""
    lines = source.splitlines()
    for index, line in enumerate(lines):
        if not re.search(rf"\bfn {name}\b", line):
            continue
        for above in reversed(lines[:index]):
            if not above.strip() or above.strip() == "}":
                break
            if re.match(r"\s*#\[(?:\w+::)*test\b", above):
                return True
    return False


def open_discrepancies(documents):
    """{requirement: discrepancies open against it}, from the overview of ECARTS."""
    found = {}
    for row in rows(section(documents["ECARTS.md"], "Vue d'ensemble"), "ECA-"):
        for identifier in re.findall(r"SRS-([A-Z]+-\d{3})", row[3]):
            found.setdefault(identifier, set()).add(row[0])
    return found


def expected_verdict(methods, coverage):
    """The verdict that a coverage allows when no discrepancy is open."""
    if "T" not in methods:
        return "à jouer sur cible" if "C" in methods else "à inspecter"
    if coverage == "relue":
        if "C" in methods:
            return "à jouer sur cible"
        return "vérifiée" if methods == {"T"} else "à inspecter"
    return {"partielle": "partielle", "non relue": "à relire", "aucune": "non vérifiée"}.get(coverage)


def check_matrix(root, documents, known):
    matrix = documents["RTM.md"]
    listed = rows(section(matrix, "Du logiciel aux tests"), "SRS-")
    lines = {row[0][4:]: row for row in listed}
    for identifier, count in Counter(row[0] for row in listed).items():
        if count > 1:
            yield f"{identifier}: {count} rows in RTM"
    for identifier in sorted(set(known) ^ set(lines)):
        yield f"SRS-{identifier}: present in only one of SRS and RTM"
    discrepancies, verdicts, tests = open_discrepancies(documents), Counter(), set()
    for identifier in discrepancies.keys() - known.keys():
        yield f"ECARTS.md: unknown requirement SRS-{identifier}"
    by_coverage = {"aucune": set(), "partielle": set()}
    for identifier, row in lines.items():
        if len(row) != 6 or len(known.get(identifier, ())) != 4:
            yield f"RTM.md: malformed row SRS-{identifier}"
            continue
        _, _, _, cited, coverage, verdict = row
        methods = set(known[identifier][3].split())
        verdicts[re.sub(r"\*|\s*\(.*", "", verdict)] += 1
        by_coverage.get(coverage, set()).add(identifier)
        names = TEST.findall(cited)
        tests.update(names)
        if "T" in methods and bool(names) == (coverage == "aucune"):
            yield f"SRS-{identifier}: coverage «{coverage}» with {len(names)} cited tests"
        if "T" not in methods and (coverage != "—" or names):
            yield f"SRS-{identifier}: tests or coverage without the method T"
        if cited.count("`") != 2 * len(names):
            yield f"SRS-{identifier}: a test is cited as `path.rs::name`"
        for path, name in names:
            file = root / path
            if not file.is_file():
                yield f"SRS-{identifier}: no file {path}"
            elif not is_test(file.read_text(encoding="utf-8"), name):
                yield f"SRS-{identifier}: no test {path}::{name}"
        against = discrepancies.get(identifier, set())
        if against != set(re.findall(r"ECA-\d+", verdict)):
            yield f"SRS-{identifier}: open discrepancies {sorted(against)}, verdict «{verdict}»"
        elif not against and verdict != expected_verdict(methods, coverage):
            yield (f"SRS-{identifier}: verdict «{verdict}» instead of "
                   f"«{expected_verdict(methods, coverage)}»")
    for title, coverage in (("Exigences sans test", "aucune"), ("Couverture partielle", "partielle")):
        listed = {row[0][4:] for row in rows(section(matrix, title), "SRS-")}
        for identifier in sorted(listed ^ by_coverage[coverage]):
            yield f"SRS-{identifier}: listed in «{title}» and coverage disagree"
    yield from check_counts(documents, verdicts, len(tests))


def check_counts(documents, verdicts, tests):
    for name, title in (("RTM.md", "Bilan"), ("VTR.md", "Exigences logicielles")):
        table = section(documents[name], title)
        published = dict(re.findall(r"^\| \**([^|*]+?)\** \| \**(\d+)\** \|$", table, re.MULTILINE))
        for verdict in VERDICTS:
            if published.get(verdict) != str(verdicts[verdict]):
                yield f"{name}: «{verdict}» published {published.get(verdict)}, counted {verdicts[verdict]}"
        if published.get("total") != str(sum(verdicts.values())):
            yield f"{name}: total published {published.get('total')}, counted {sum(verdicts.values())}"
    expected = (
        ("RTM.md", r"(\d+) tests distincts", tests),
        ("README.md", r"rédigé, (\d+) exigences \|\n\| \[SAD\]", sum(verdicts.values())),
        ("README.md", r"complète ; (\d+) lignes", verdicts["à relire"]),
        ("README.md", r"rédigé, (\d+) exigences \|\n\| \[SRS\]",
         sum(len(row) == 5 for row in rows(documents["SyRS.md"], "SYS-"))),
    )
    for name, pattern, count in expected:
        match = re.search(pattern, documents[name])
        if not match or int(match[1]) != count:
            yield f"{name}: published {match and match[1]} for «{pattern}», counted {count}"


def check_kept(root, base, defined, documents):
    """An identifier is never deleted: a withdrawn one keeps its row."""
    names = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "--name-only", f"{base}:{DOCS}"],
        capture_output=True, text=True, check=False)
    if names.returncode:
        yield f"--base {base}: {names.stderr.strip()}"
        return
    before = {}
    for name in names.stdout.split():
        if name.endswith(".md"):
            shown = subprocess.run(["git", "-C", str(root), "show", f"{base}:{DOCS}/{name}"],
                                   capture_output=True, text=True, check=True)
            before[name] = without_code_blocks(shown.stdout)
    kept = set(defined) | {row[0] for row in rows(documents.get("REPRISE.md", ""), "ECA-")}
    for identifier in sorted(set(definitions(before)) - kept):
        yield f"{identifier}: defined by {base}, now missing"


def load(root):
    return {file.name: without_code_blocks(file.read_text(encoding="utf-8"))
            for file in sorted((Path(root) / DOCS).glob("*.md"))}


def findings(root, base=None, documents=None):
    root = Path(root)
    documents = documents or load(root)
    defined, known = definitions(documents), requirements(documents)
    found = [
        *check_references(root, documents, defined),
        *check_tables(documents),
        *check_requirements(documents),
        *check_parents(documents, known),
        *check_system_tests(documents),
        *check_matrix(root, documents, known),
    ]
    if base:
        found += check_kept(root, base, defined, documents)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", help="revision whose identifiers must all still exist")
    arguments = parser.parse_args()
    found = findings(Path(__file__).resolve().parents[1], arguments.base)
    for finding in found:
        print(finding)
    print(f"Documentation d'ingénierie : {len(found)} anomalie(s).")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
