"""Offline MITRE ATT&CK data: the pinned Enterprise bundle, cut down to what this project uses.

The full bundle (STIX 2.1 JSON, 55 MB) is pinned in soc_engine.datasets and downloaded to
datasets/attack/, which git ignores. extract_subset() keeps every tactic, the techniques the
Python rules map and their parent techniques. That small file, mitre-attack/attack-subset.json,
is committed, so the mapper works offline without the download.

STIX in brief: a bundle is a list of objects. Techniques are "attack-pattern" objects, tactics are
"x-mitre-tactic" objects, and the matrix ("x-mitre-matrix") lists the tactics in order. An
object's ATT&CK ID (T1110.001, TA0006) and web page are in its external_references entry whose
source_name is "mitre-attack". A technique's tactics are its kill_chain_phases.
"""

import functools
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

REPO_ROOT = Path(__file__).resolve().parents[3]
SUBSET_PATH = REPO_ROOT / "mitre-attack" / "attack-subset.json"
DOMAIN = "enterprise-attack"
TECHNIQUE_ID = re.compile(r"T\d{4}(\.\d{3})?")
SUBSET_ABOUT = (
    "An extract of MITRE ATT&CK (Enterprise): every tactic, the techniques this project maps and "
    "their parent techniques. Do not edit by hand; regenerate with: python -m soc_engine.mitre.build"
)


@dataclass(frozen=True)
class Tactic:
    tactic_id: str  # TA0006
    shortname: str  # credential-access: the form Navigator layers and Sigma tags use
    name: str  # Credential Access
    url: str


@dataclass(frozen=True)
class Technique:
    technique_id: str  # T1110.001
    name: str  # its own name: "Password Guessing"
    full_name: str  # how ATT&CK lists a sub-technique: "Brute Force: Password Guessing"
    tactics: tuple[str, ...]  # tactic shortnames, in matrix order
    platforms: tuple[str, ...]
    url: str
    parent_id: str | None = None  # T1110 for T1110.001; None for a technique


@dataclass(frozen=True)
class AttackCatalogue:
    """The techniques and tactics of one pinned ATT&CK version."""

    version: str  # "20.1"
    modified: str  # when MITRE last changed this version
    copyright: str  # MITRE's statement, which must travel with the data
    source: Mapping[str, str]  # repository, commit, path and SHA-256 of the full bundle
    tactics: tuple[Tactic, ...]  # matrix order
    techniques: Mapping[str, Technique]  # by ID

    def technique(self, technique_id: str) -> Technique:
        try:
            return self.techniques[technique_id]
        except KeyError:
            # "from None" hides the KeyError, so the error shows only the useful message.
            raise ValueError(
                f"{technique_id} is not in the ATT&CK v{self.version} subset; if a rule now maps "
                "it, run python -m soc_engine.mitre.build"
            ) from None

    def tactic(self, key: str) -> Tactic:
        """A tactic by name ("Credential Access"), shortname or ID."""
        for tactic in self.tactics:
            if key in (tactic.name, tactic.shortname, tactic.tactic_id):
                return tactic
        raise ValueError(f"{key!r} is not an ATT&CK v{self.version} tactic")

    def tactics_of(self, technique_id: str) -> tuple[Tactic, ...]:
        return tuple(self.tactic(shortname) for shortname in self.technique(technique_id).tactics)

    def tactic_position(self, key: str) -> int:
        """Where the tactic stands in the matrix: 0 for Reconnaissance."""
        return self.tactics.index(self.tactic(key))


# ---------------------------------------------------------------- reading the full bundle


def read_bundle(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        bundle = json.load(handle)
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError(f"{path.name} is not a STIX bundle")
    return bundle


def mitre_reference(stix_object: dict) -> dict:
    """The external reference that holds the ATT&CK ID and URL, or {} if there is none."""
    for reference in stix_object.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference
    return {}


def is_current(stix_object: dict) -> bool:
    """False for revoked (replaced by another object) or deprecated (withdrawn) objects."""
    return not stix_object.get("revoked", False) and not stix_object.get("x_mitre_deprecated", False)


def only(objects: list[dict], kind: str) -> dict:
    if len(objects) != 1:
        raise ValueError(f"expected one {kind} object in the bundle, found {len(objects)}")
    return objects[0]


def extract_subset(bundle: dict, technique_ids: Iterable[str], source: dict[str, str]) -> dict:
    """The JSON-ready subset: every tactic, the given techniques and their parents.

    Raises ValueError if a technique is unknown, revoked or deprecated in this ATT&CK version:
    rules must never map retired techniques.
    """
    objects = bundle["objects"]
    collection = only([o for o in objects if o.get("type") == "x-mitre-collection"], "x-mitre-collection")
    matrix = only([o for o in objects if o.get("type") == "x-mitre-matrix" and is_current(o)], "x-mitre-matrix")
    version = collection["x_mitre_version"]

    tactic_objects = {o["id"]: o for o in objects if o.get("type") == "x-mitre-tactic"}
    tactics = []
    for ref in matrix["tactic_refs"]:  # tactic_refs lists the tactics in matrix order
        tactic = tactic_objects[ref]
        reference = mitre_reference(tactic)
        tactics.append({
            "id": reference["external_id"],
            "shortname": tactic["x_mitre_shortname"],
            "name": tactic["name"],
            "url": reference["url"],
        })
    order = [tactic["shortname"] for tactic in tactics]

    current = {}  # ATT&CK ID -> attack-pattern object, current techniques only
    for stix_object in objects:
        if stix_object.get("type") != "attack-pattern" or not is_current(stix_object):
            continue
        technique_id = mitre_reference(stix_object).get("external_id")
        if technique_id in current:
            raise ValueError(f"{technique_id} appears twice in the bundle")
        current[technique_id] = stix_object

    wanted = set()
    for technique_id in technique_ids:
        if technique_id not in current:
            raise ValueError(f"{technique_id} is not a current technique in ATT&CK v{version} "
                             "(unknown, revoked or deprecated)")
        wanted.add(technique_id)
        if "." in technique_id:
            wanted.add(technique_id.split(".")[0])  # the parent, for the full name

    techniques = []
    for technique_id in sorted(wanted):  # "T1059" sorts before "T1059.001"
        stix_object = current[technique_id]
        if stix_object.get("x_mitre_is_subtechnique", False) != ("." in technique_id):
            raise ValueError(f"{technique_id}: sub-technique flag does not match the ID")
        phases = {phase["phase_name"] for phase in stix_object.get("kill_chain_phases", [])
                  if phase.get("kill_chain_name") == "mitre-attack"}
        entry = {
            "id": technique_id,
            "name": stix_object["name"],
            "tactics": [shortname for shortname in order if shortname in phases],
            "platforms": sorted(stix_object.get("x_mitre_platforms", [])),
            "url": mitre_reference(stix_object)["url"],
        }
        if "." in technique_id:
            entry["parent"] = technique_id.split(".")[0]
        techniques.append(entry)

    markings = {o["id"]: o for o in objects if o.get("type") == "marking-definition"}
    statements = [markings[ref]["definition"]["statement"] for ref in collection.get("object_marking_refs", [])]
    return {
        "about": SUBSET_ABOUT,
        "attack": {
            "domain": DOMAIN,
            "name": collection["name"],
            "version": version,
            "modified": collection["modified"],
        },
        "copyright": " ".join(statements),
        "source": dict(source),
        "tactics": tactics,
        "techniques": techniques,
    }


def subset_json(subset: dict) -> str:
    """The exact text written to attack-subset.json (tests compare it byte for byte)."""
    return json.dumps(subset, indent=2, ensure_ascii=True) + "\n"


# ---------------------------------------------------------------- the committed subset


def catalogue_from_subset(subset: dict) -> AttackCatalogue:
    try:
        tactics = tuple(Tactic(t["id"], t["shortname"], t["name"], t["url"]) for t in subset["tactics"])
        names = {entry["id"]: entry["name"] for entry in subset["techniques"]}
        techniques = {}
        for entry in subset["techniques"]:
            parent = entry.get("parent")
            full_name = f"{names[parent]}: {entry['name']}" if parent else entry["name"]
            techniques[entry["id"]] = Technique(
                technique_id=entry["id"],
                name=entry["name"],
                full_name=full_name,
                tactics=tuple(entry["tactics"]),
                platforms=tuple(entry["platforms"]),
                url=entry["url"],
                parent_id=parent,
            )
        return AttackCatalogue(
            version=subset["attack"]["version"],
            modified=subset["attack"]["modified"],
            copyright=subset["copyright"],
            # MappingProxyType is a read-only view of a dict: the cached catalogue below is
            # shared by every caller, so nobody may change it.
            source=MappingProxyType(dict(subset["source"])),
            tactics=tactics,
            techniques=MappingProxyType(techniques),
        )
    except (KeyError, TypeError) as error:
        raise ValueError(f"not a valid ATT&CK subset: missing or wrong field {error}") from None


# functools.cache remembers the result for each path, so the file is read only once.
@functools.cache
def load_catalogue(path: Path = SUBSET_PATH) -> AttackCatalogue:
    with path.open(encoding="utf-8") as handle:
        return catalogue_from_subset(json.load(handle))
