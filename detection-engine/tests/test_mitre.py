"""MITRE ATT&CK mapper (Phase 6): pinned data, reviewed mappings, checks, Navigator layers, CLI."""

import copy
import json

import pytest
from builders import DOMAIN_SID, group_change, user_created
from scenario6_dataset import DATASET_PATH

from soc_engine.correlation import correlate
from soc_engine.datasets import ATTACK_BUNDLE, MANIFEST, SOURCES
from soc_engine.mitre import RATIONALE, SUBSET_PATH, load_catalogue, map_alert, map_incident
from soc_engine.mitre import navigator
from soc_engine.mitre.__main__ import main
from soc_engine.mitre.attack import catalogue_from_subset, extract_subset, read_bundle, subset_json
from soc_engine.mitre.build import build_subset
from soc_engine.mitre.build import main as build_main
from soc_engine.mitre.coverage import (
    RuleTags,
    all_rule_tags,
    check_all,
    check_python_rules,
    check_ruleset_tags,
    detection_coverage,
    sigma_tags,
    wazuh_tags,
)
from soc_engine.mitre.mapper import reviewed_mapping
from soc_engine.mitre.navigator import (
    COVERAGE_LAYER_PATH,
    coverage_layer,
    incident_layer,
    layer_json,
    validate_layer,
)
from soc_engine.parser import parse_file
from soc_engine.rules import ALL_RULES, run_rules

CATALOGUE = load_catalogue()

# (tactic, technique) of each incident on each public file, in matrix order. Files not listed:
# no incidents.
EXPECTED_ON_PUBLIC_DATASETS = {
    "Network_Service_Guest_added_to_admins_4732.evtx": [[("Privilege Escalation", "T1098")]],
    "temp_scheduled_task_4698_4699.evtx": [[("Persistence", "T1053.005")]],
    "discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx": [[("Execution", "T1059.001")]],
    "schtask_create.zip": [[("Persistence", "T1053.005"), ("Stealth", "T1036.004")]],
    "cmd_userinitmprlogonscript_batch.zip": [[("Persistence", "T1037.001")]],
}


@pytest.fixture(scope="module")
def scenario():
    """Scenario 6: (incidents, findings of each incident)."""
    events = list(parse_file(DATASET_PATH))
    incidents = correlate(run_rules(events), events)
    return incidents, [map_incident(incident) for incident in incidents]


class FakeRule:
    """Just the attributes the ATT&CK checks read."""

    def __init__(self, rule_id, mitre, tactic):
        self.rule_id, self.mitre, self.tactic = rule_id, tuple(mitre), tactic


# ---------------------------------------------------------------- the pinned ATT&CK data


def test_pinned_catalogue_loads():
    assert CATALOGUE.version == "20.1"
    assert CATALOGUE.copyright.startswith("Copyright 2015-2026, The MITRE Corporation.")
    assert [t.tactic_id for t in CATALOGUE.tactics][:3] == ["TA0043", "TA0042", "TA0001"]
    assert len(CATALOGUE.tactics) == 15 and CATALOGUE.tactics[-1].name == "Impact"
    # The subset records exactly which bundle it came from.
    assert CATALOGUE.source["commit"] == SOURCES["attack"][1]
    assert CATALOGUE.source["sha256"] == ATTACK_BUNDLE.sha256


def test_technique_names_tactics_and_parents():
    guessing = CATALOGUE.technique("T1110.001")

    assert guessing.full_name == "Brute Force: Password Guessing"
    assert (guessing.name, guessing.parent_id) == ("Password Guessing", "T1110")
    assert guessing.url == "https://attack.mitre.org/techniques/T1110/001"
    assert CATALOGUE.technique("T1046").parent_id is None
    tactics = [tactic.name for tactic in CATALOGUE.tactics_of("T1053.005")]
    assert tactics == ["Execution", "Persistence", "Privilege Escalation"]


def test_attack_v20_renamed_defense_evasion():
    # ATT&CK v20 split Defense Evasion into Stealth (TA0005, the old ID) and Defense Impairment.
    assert CATALOGUE.tactic("TA0005").name == "Stealth"
    assert CATALOGUE.tactic("defense-impairment").tactic_id == "TA0112"
    with pytest.raises(ValueError, match="not an ATT&CK v20.1 tactic"):
        CATALOGUE.tactic("Defense Evasion")


def test_unknown_technique_is_refused_and_the_catalogue_is_read_only():
    with pytest.raises(ValueError, match="not in the ATT&CK v20.1 subset"):
        CATALOGUE.technique("T1999")
    with pytest.raises(TypeError):  # a MappingProxyType cannot be changed
        CATALOGUE.techniques["T1999"] = CATALOGUE.technique("T1046")


def test_subset_holds_the_rule_techniques_and_their_parents_only():
    used = {technique for rule in ALL_RULES for technique in rule.mitre}
    parents = {technique.split(".")[0] for technique in used}

    assert set(CATALOGUE.techniques) == used | parents


def test_committed_subset_matches_the_pinned_bundle():
    if not ATTACK_BUNDLE.local_path.is_file():
        pytest.skip("ATT&CK bundle not downloaded: run python -m soc_engine.datasets")

    expected = subset_json(build_subset(ATTACK_BUNDLE.local_path))

    assert SUBSET_PATH.read_text(encoding="utf-8") == expected, "run python -m soc_engine.mitre.build"


# ---------------------------------------------------------------- extracting a subset


def stix(kind, attack_id=None, **fields):
    """A minimal STIX object of the given type."""
    item = {"type": kind, "id": f"{kind}--{attack_id or 'x'}", **fields}
    if attack_id:
        item["external_references"] = [
            {"source_name": "mitre-attack", "external_id": attack_id, "url": f"https://example.org/{attack_id}"}
        ]
    return item


def phases(*names):
    return [{"kill_chain_name": "mitre-attack", "phase_name": name} for name in names]


def tiny_bundle(*extra):
    return {"type": "bundle", "id": "bundle--1", "objects": [
        stix("x-mitre-collection", name="Enterprise ATT&CK", x_mitre_version="99.0", modified="2030-01-01T00:00:00Z",
             object_marking_refs=["marking-definition--m"]),
        {"type": "marking-definition", "id": "marking-definition--m", "definition": {"statement": "Copyright MITRE."}},
        stix("x-mitre-matrix", tactic_refs=["x-mitre-tactic--TA0006", "x-mitre-tactic--TA0003"]),
        stix("x-mitre-tactic", "TA0003", name="Persistence", x_mitre_shortname="persistence"),
        stix("x-mitre-tactic", "TA0006", name="Credential Access", x_mitre_shortname="credential-access"),
        stix("attack-pattern", "T1110", name="Brute Force", kill_chain_phases=phases("credential-access")),
        stix("attack-pattern", "T1110.001", name="Password Guessing", x_mitre_is_subtechnique=True,
             kill_chain_phases=phases("persistence", "credential-access"), x_mitre_platforms=["Windows", "Linux"]),
        stix("attack-pattern", "T1999", name="Retired", revoked=True),
        stix("attack-pattern", "T1998", name="Withdrawn", x_mitre_deprecated=True),
        *extra,
    ]}


def test_extract_subset_keeps_matrix_order_parents_and_copyright():
    subset = extract_subset(tiny_bundle(), ["T1110.001"], {"commit": "abc"})

    assert [t["shortname"] for t in subset["tactics"]] == ["credential-access", "persistence"]  # matrix order
    assert [t["id"] for t in subset["techniques"]] == ["T1110", "T1110.001"]  # the parent is added
    guessing = subset["techniques"][1]
    assert guessing["tactics"] == ["credential-access", "persistence"]  # matrix order, not file order
    assert (guessing["parent"], guessing["platforms"]) == ("T1110", ["Linux", "Windows"])
    assert (subset["attack"]["version"], subset["copyright"], subset["source"]) == ("99.0", "Copyright MITRE.", {"commit": "abc"})
    assert catalogue_from_subset(subset).technique("T1110.001").full_name == "Brute Force: Password Guessing"


@pytest.mark.parametrize("technique_id", ["T1999", "T1998", "T1234"])
def test_extract_subset_refuses_revoked_deprecated_or_unknown_techniques(technique_id):
    with pytest.raises(ValueError, match="not a current technique in ATT&CK v99.0"):
        extract_subset(tiny_bundle(), [technique_id], {})


def test_extract_subset_refuses_inconsistent_data():
    duplicate = stix("attack-pattern", "T1110", name="Brute Force again")
    with pytest.raises(ValueError, match="appears twice"):
        extract_subset(tiny_bundle(duplicate), ["T1110"], {})

    bundle = tiny_bundle()
    bundle["objects"][6]["x_mitre_is_subtechnique"] = False  # T1110.001 claims to be a technique
    with pytest.raises(ValueError, match="sub-technique flag"):
        extract_subset(bundle, ["T1110.001"], {})


def test_bad_subset_or_bundle_files_are_refused(tmp_path):
    with pytest.raises(ValueError, match="not a valid ATT&CK subset"):
        catalogue_from_subset({"tactics": []})
    path = tmp_path / "not_a_bundle.json"
    path.write_text('{"type": "something-else"}', encoding="utf-8")
    with pytest.raises(ValueError, match="not a STIX bundle"):
        read_bundle(path)


# ---------------------------------------------------------------- every mapping in the project


def test_every_mapping_in_the_project_is_valid():
    assert check_all() == []


def test_every_rule_technique_has_exactly_one_reviewed_rationale():
    mapped = {(rule.rule_id, technique) for rule in ALL_RULES for technique in rule.mitre}

    assert set(RATIONALE) == mapped
    for key, (_, text) in RATIONALE.items():  # each one a full sentence an analyst can read out
        assert text.endswith("."), key


def test_every_rule_tactic_is_a_tactic_of_one_of_its_techniques():
    for rule in ALL_RULES:
        stage = CATALOGUE.tactic(rule.tactic).shortname
        assert any(stage in CATALOGUE.technique(t).tactics for t in rule.mitre), rule.rule_id


def test_python_rule_check_reports_each_kind_of_problem():
    rules = [
        FakeRule("PY-TEST-001", ["T1046"], "Discovery"),  # no rationale
        FakeRule("PY-TEST-002", ["T1046"], "Discovery"),  # rationale names a tactic T1046 lacks
        FakeRule("PY-TEST-003", ["T1999"], "Discovery"),  # not in ATT&CK
        FakeRule("PY-TEST-004", ["T1046"], "Persistence"),  # rule stage not backed by a technique
    ]
    rationale = {
        ("PY-TEST-002", "T1046"): ("Persistence", "why"),
        ("PY-TEST-003", "T1999"): ("Discovery", "why"),
        ("PY-TEST-004", "T1046"): ("Discovery", "why"),
        ("PY-TEST-004", "T1110.001"): ("Credential Access", "why"),  # the rule does not map it
    }

    problems = "\n".join(check_python_rules(rules, CATALOGUE, rationale))

    assert "PY-TEST-001 maps T1046 but RATIONALE has no reviewed entry" in problems
    assert "PY-TEST-002: T1046 is not a Persistence technique" in problems
    assert "T1999 is not in the ATT&CK v20.1 subset" in problems
    assert "PY-TEST-004: its tactic Persistence is not a tactic of any of its techniques" in problems
    assert "RATIONALE has PY-TEST-004 / T1110.001, but the rule does not map it" in problems


def test_wazuh_and_sigma_check_reports_each_kind_of_problem():
    tags = [
        RuleTags("Wazuh", "100999", ("PY-AUTH-001",), ("T1046",)),  # counterpart does not map it
        RuleTags("Wazuh", "100998", (), ("T1110.001",)),  # no counterpart named
        RuleTags("Sigma", "old.yml", ("PY-PS-001",), ("T1027.010",), ("defense-evasion",)),  # pre-v20 tactic
        RuleTags("Sigma", "odd.yml", ("PY-NET-003",), ("T1046",), ("persistence",)),  # tactic not backed
        RuleTags("Sigma", "gone.yml", ("PY-NET-003",), ("T1999",)),  # not in ATT&CK
    ]

    problems = "\n".join(check_ruleset_tags(tags, ALL_RULES, CATALOGUE))

    assert "Wazuh 100999: T1046 is not mapped by PY-AUTH-001" in problems
    assert "Wazuh 100998: no known Python counterpart named" in problems
    assert "Sigma old.yml: attack.defense-evasion is not an ATT&CK v20.1 tactic" in problems
    assert "Sigma odd.yml: attack.persistence is not a tactic of any of its technique tags" in problems
    assert "Sigma gone.yml: T1999 is not a current technique in ATT&CK v20.1" in problems


def test_tag_readers_find_every_wazuh_and_sigma_mapping():
    wazuh = {item.rule: item for item in wazuh_tags()}
    sigma = {item.rule: item for item in sigma_tags()}

    # Scenarios 1 and 2, live lab events 2026-12-14 and 2026-12-15
    validated = {"100100", "100101", "100102", "100110", "100111", "100112", "100113", "100114", "100140",
                 "100120", "100121", "100122", "100123", "100124", "100127", "100128", "100129", "100130",
                 "100150", "100151", "100152", "100141", "100142", "100145"}
    assert len(wazuh) == 27
    assert all(item.pending_lab_validation == (rule not in validated) for rule, item in wazuh.items())
    assert wazuh["100102"].techniques == ("T1110.001", "T1078")
    assert wazuh["100102"].counterparts == ("PY-AUTH-003",)
    assert len(sigma) == 23 and all(item.pending_lab_validation for item in sigma.values())
    failed = sigma["win_security_failed_logon.yml"]
    assert (failed.techniques, failed.tactics) == (("T1110",), ("credential-access",))
    assert failed.counterparts == ("PY-AUTH-001", "PY-AUTH-002")


# ---------------------------------------------------------------- mapping alerts and incidents


def test_alert_mapping_cites_rationale_reasons_and_evidence(scenario):
    incidents, _ = scenario
    encoded = next(alert for alert in incidents[0].alerts if alert.rule_id == "PY-PS-001")

    mappings = map_alert(encoded)

    assert [(m.technique.technique_id, m.tactic.name) for m in mappings] == [
        ("T1059.001", "Execution"), ("T1027.010", "Stealth"), ("T1564.003", "Stealth"),
    ]
    for mapping in mappings:
        assert mapping.rationale == RATIONALE[("PY-PS-001", mapping.technique.technique_id)][1]
        assert mapping.reasons == encoded.reasons
        assert mapping.evidence == tuple(event.raw_ref for event in encoded.evidence)
    data = json.loads(json.dumps(mappings[1].to_dict()))
    assert (data["technique"], data["tactic_id"]) == ("Obfuscated Files or Information: Command Obfuscation", "TA0005")


def test_scenario6_incident_techniques_in_matrix_order(scenario):
    _, findings = scenario

    actual = [[(f.tactic.name, f.technique.technique_id, f.alert_refs, f.rule_ids) for f in group] for group in findings]

    assert actual == [
        [
            ("Initial Access", "T1078.002", ("A2",), ("PY-AUTH-003",)),
            ("Execution", "T1059.001", ("A3", "A5"), ("PY-PS-001", "PY-NET-002")),
            ("Persistence", "T1053.005", ("A4",), ("PY-PERS-001",)),
            ("Stealth", "T1027.010", ("A3",), ("PY-PS-001",)),
            ("Stealth", "T1564.003", ("A3",), ("PY-PS-001",)),
            ("Credential Access", "T1110.001", ("A1", "A2"), ("PY-AUTH-001", "PY-AUTH-003")),
            ("Command and Control", "T1071.001", ("A6",), ("PY-NET-001",)),
        ],
        [("Persistence", "T1547.001", ("A1",), ("PY-PERS-002",))],
    ]
    guessing = findings[0][5]
    assert len(guessing.rationales) == 2  # one per rule: each explains its own evidence
    assert len(guessing.evidence) == len(set(guessing.evidence)) == 7  # 6 failures + the success


def test_one_technique_can_appear_under_two_tactics():
    new_sid = DOMAIN_SID + "-1500"
    events = [user_created(at=0, user="helpdesk2", sid=new_sid), group_change(at=120, member_sid=new_sid)]

    incident = correlate(run_rules(events), events)[0]
    found = [(f.tactic.name, f.technique.technique_id, f.rule_ids) for f in map_incident(incident)]

    assert found == [
        ("Persistence", "T1098", ("PY-ACCT-002",)),  # a new admin account kept for later
        ("Persistence", "T1136.001", ("PY-ACCT-002",)),
        ("Privilege Escalation", "T1098", ("PY-ACCT-001",)),  # the group change grants rights
    ]


def test_unreviewed_pair_is_refused():
    with pytest.raises(ValueError, match="no reviewed entry"):
        reviewed_mapping("PY-AUTH-001", "T1046", CATALOGUE)


@pytest.mark.parametrize("file_name", [item.local_path.name for item in MANIFEST])
def test_mappings_on_public_datasets(dataset_file, file_name):
    events = list(parse_file(dataset_file(file_name)))

    incidents = correlate(run_rules(events), events)
    actual = [[(f.tactic.name, f.technique.technique_id) for f in map_incident(i)] for i in incidents]

    assert actual == EXPECTED_ON_PUBLIC_DATASETS.get(file_name, [])


# ---------------------------------------------------------------- coverage and Navigator layers


def test_coverage_counts_detection_layers():
    coverage = {item.technique_id: item.layers for item in detection_coverage(all_rule_tags())}

    assert coverage["T1110.001"] == ("Python", "Wazuh", "Sigma")
    assert coverage["T1071.001"] == ("Python",)  # beaconing cannot be written as a Wazuh/Sigma rule
    assert coverage["T1110"] == ("Sigma",)  # the generic failed-logon building block
    assert set(coverage) == {t for item in all_rule_tags() for t in item.techniques}


def test_committed_coverage_layer_is_valid_and_up_to_date():
    layer = coverage_layer(detection_coverage(all_rule_tags()), CATALOGUE)

    assert validate_layer(layer, CATALOGUE) == []
    assert COVERAGE_LAYER_PATH.read_text(encoding="utf-8") == layer_json(layer), "run python -m soc_engine.mitre.build"


def test_coverage_layer_content():
    layer = json.loads(COVERAGE_LAYER_PATH.read_text(encoding="utf-8"))
    entries = {entry["techniqueID"]: entry for entry in layer["techniques"]}

    assert layer["versions"] == {"attack": "20", "navigator": "5.3.2", "layer": "4.5"}
    assert layer["filters"] == {"platforms": ["Windows"]}
    assert entries["T1110.001"]["score"] == 3
    assert entries["T1071.001"]["score"] == 1
    assert entries["T1071.001"]["metadata"] == [{"name": "Python", "value": "PY-NET-001"}]
    assert entries["T1547"] == {"techniqueID": "T1547", "showSubtechniques": True}  # opens the parent
    assert {"name": "Copyright", "value": CATALOGUE.copyright} in layer["metadata"]
    assert "pending lab validation" in layer["description"]


def test_incident_layer_cites_evidence_without_log_text(scenario, monkeypatch):
    incidents, findings = scenario
    monkeypatch.setattr(navigator, "MAX_EVIDENCE", 3)

    layer = incident_layer(incidents[0], findings[0], CATALOGUE)
    entries = {(entry["techniqueID"], entry.get("tactic")): entry for entry in layer["techniques"]}

    assert validate_layer(layer, CATALOGUE) == []
    task = entries[("T1053.005", "persistence")]
    assert task["metadata"][:2] == [{"name": "Rules", "value": "PY-PERS-001"}, {"name": "Alerts", "value": "A4"}]
    assert task["comment"] == RATIONALE[("PY-PERS-001", "T1053.005")][1]
    guessing = entries[("T1110.001", "credential-access")]
    assert guessing["metadata"][-1] == {"name": "Evidence", "value": "... and 4 more"}
    assert entries[("T1053", "persistence")]["showSubtechniques"] is True
    assert "cdn.example.net" not in layer_json(layer)  # DNS name from the logs: never in a layer


def broken(change):
    """A copy of a valid layer with one change applied."""
    layer = copy.deepcopy(json.loads(COVERAGE_LAYER_PATH.read_text(encoding="utf-8")))
    change(layer)
    return layer


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (lambda layer: layer.pop("name"), "name is required"),
        (lambda layer: layer["versions"].update(layer="4.4"), 'versions.layer must be "4.5"'),
        (lambda layer: layer["versions"].update(navigator="4.8.1"), "at least"),
        (lambda layer: layer.update(domain="attack"), "domain must be one of"),
        (lambda layer: layer.update(colour="red"), "unknown layer field 'colour'"),
        (lambda layer: layer["techniques"][0].update(techniqueID="T123"), "must look like T1234"),
        (lambda layer: layer["techniques"][0].update(score="high"), "score must be a number"),
        (lambda layer: layer["techniques"][0].update(score=True), "score must be a number"),
        (lambda layer: layer["techniques"][0].update(color="red"), "color must be #rrggbb"),
        (lambda layer: layer["gradient"].update(maxValue=1), "maxValue > minValue"),
        (lambda layer: layer["techniques"][0].update(links=[{"label": "x", "url": "attack.mitre.org"}]), "protocol"),
        (lambda layer: layer["techniques"][0].update(metadata=[{"name": "x"}]), "exactly name and value"),
        (lambda layer: layer.update(layout={"layout": "grid"}), "layout.layout must be"),
        (lambda layer: layer.update(filters={"platforms": "Windows"}), "filters.platforms must be a list"),
        (lambda layer: layer.update(legendItems={"label": "x"}), "legendItems must be a list"),
        (lambda layer: layer["techniques"].append({"techniqueID": "T1999"}), "not in the ATT&CK v20.1 subset"),
        (lambda layer: layer["techniques"].append({"techniqueID": "T1046", "tactic": "persistence"}),
         "T1046 is not a persistence technique"),
    ],
)
def test_validate_layer_rejects_broken_layers(change, problem):
    problems = validate_layer(broken(change), CATALOGUE)

    assert any(problem in item for item in problems), problems


def test_validate_layer_needs_an_object():
    assert validate_layer([]) == ["a layer must be a JSON object"]


# ---------------------------------------------------------------- command line and build tool


def test_cli_prints_each_technique_with_why_and_evidence(capsys):
    assert main([str(DATASET_PATH)]) == 0

    captured = capsys.readouterr()
    lines = captured.out.splitlines()
    assert lines[0].startswith("INC-20260112-")
    assert (
        "  Credential Access    T1110.001  Brute Force: Password Guessing  [A1, A2: PY-AUTH-001, PY-AUTH-003]"
        in lines
    )
    assert any(line.startswith("      why: Many failed logons (4625)") for line in lines)
    assert any(line.startswith("      evidence: scenario6_multi_stage.jsonl#line=") and "(+2 more)" in line for line in lines)
    assert "The MITRE Corporation" in captured.err


def test_cli_json_and_navigator_layers(capsys, tmp_path):
    assert main([str(DATASET_PATH), "--json", "--layers", str(tmp_path)]) == 0

    incidents = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [len(item["techniques"]) for item in incidents] == [7, 1]
    assert incidents[0]["techniques"][0]["technique_id"] == "T1078.002"
    for item in incidents:
        layer = json.loads((tmp_path / f"{item['incident_id']}.json").read_text(encoding="utf-8"))
        assert validate_layer(layer, CATALOGUE) == []


def test_cli_reports_unreadable_input(capsys, tmp_path):
    assert main([str(tmp_path / "missing.evtx")]) == 1
    assert "error:" in capsys.readouterr().err


def test_build_tool_refuses_a_bundle_that_is_not_the_pinned_one(capsys, tmp_path):
    fake = tmp_path / "enterprise-attack.json"
    fake.write_text(json.dumps(tiny_bundle()), encoding="utf-8")
    before = SUBSET_PATH.read_text(encoding="utf-8")

    assert build_main(["--bundle", str(fake)]) == 1
    assert "does not match the pin" in capsys.readouterr().err
    assert SUBSET_PATH.read_text(encoding="utf-8") == before  # nothing was written

    assert build_main(["--bundle", str(tmp_path / "missing.json")]) == 1
    assert "python -m soc_engine.datasets" in capsys.readouterr().err
