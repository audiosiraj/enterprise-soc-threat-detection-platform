"""Download the public test datasets used by the tests (a development helper).

Run from the detection-engine folder:  ..\\.venv\\Scripts\\python.exe -m soc_engine.datasets

Every file is pinned to a fixed commit of its source repository and checked against the SHA-256
recorded below, so the tests always see exactly the same bytes. Files go into
detection-engine/datasets/, which Git ignores: raw third-party data is never committed.
The engine itself never downloads anything; only this helper does.
"""

import hashlib
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

DATASETS_DIR = Path(__file__).resolve().parent.parent / "datasets"

# Local folder name -> (GitHub repository, pinned commit, licence)
SOURCES = {
    "evtx-attack-samples": (
        "sbousseaden/EVTX-ATTACK-SAMPLES",
        "4ceed2f4706daf601c212a8f91c113dd85349a2c",
        "GPL-3.0",
    ),
    "otrf": (
        "OTRF/Security-Datasets",
        "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87",
        "MIT",
    ),
    # The commit tagged v4.14.11. Wazuh's built-in Windows rules: the offline checks of our
    # custom Wazuh rules need them as parents (see soc_engine/rulesets/wazuh.py).
    "wazuh": (
        "wazuh/wazuh",
        "8305693956b88042917970c8d22b1277d41865cf",
        "GPL-2.0",
    ),
    # MITRE ATT&CK v20.1 (Enterprise) in STIX 2.1: the pinned data of the ATT&CK mapper.
    "attack": (
        "mitre-attack/attack-stix-data",
        "a8db2f52eb933c9c99060c123e088b3326d3a607",
        "MITRE ATT&CK Terms of Use",
    ),
}


@dataclass(frozen=True)
class DatasetFile:
    source: str  # a key of SOURCES
    repo_path: str  # path of the file inside the source repository
    sha256: str  # expected SHA-256 of the file's bytes

    # @property lets us write dataset.local_path (no brackets) for a computed value.
    @property
    def local_path(self) -> Path:
        return DATASETS_DIR / self.source / Path(self.repo_path).name

    @property
    def url(self) -> str:
        repository, commit, _licence = SOURCES[self.source]
        quoted_path = urllib.parse.quote(self.repo_path)  # e.g. a space becomes %20
        return f"https://raw.githubusercontent.com/{repository}/{commit}/{quoted_path}"


# Chosen to avoid attack-tool payloads, because Defender runs on the development laptop.
MANIFEST = (
    DatasetFile(
        "evtx-attack-samples",
        "Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx",
        "75f199b68d473172705bf874720b01820317fdd7aa4843545c98720dd6de197f",
    ),
    DatasetFile(
        "evtx-attack-samples",
        "Persistence/Network_Service_Guest_added_to_admins_4732.evtx",
        "9619b9d9d7bb8a277080167ff639fd9162e3d88d61d674cf1606beadce17ea5a",
    ),
    DatasetFile(
        "evtx-attack-samples",
        "Execution/temp_scheduled_task_4698_4699.evtx",
        "a7decf0fbabc340e37de7e7c39fddd5398a7106a4f6acded0ea1d2ffa6bf8b70",
    ),
    DatasetFile(
        "evtx-attack-samples",
        "Execution/exec_sysmon_1_ftp.evtx",
        "aadae0e31b5f2310284687062010251fdd9ed9b8e8d76be14b79896d05f970ef",
    ),
    DatasetFile(
        "evtx-attack-samples",
        "Discovery/discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx",
        "a743d37d41d7b88e85ff11baaa2050739fd68703a53ac94cc06df4a28a59ede4",
    ),
    DatasetFile(
        "otrf",
        "datasets/atomic/windows/lateral_movement/host/schtask_create.zip",
        "74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de",
    ),
    DatasetFile(
        "otrf",
        "datasets/atomic/windows/persistence/host/cmd_userinitmprlogonscript_batch.zip",
        "53a01d6976b7567a2464628d850c51cc48b1a91a932cd2b0e110a510bcedf858",
    ),
)


# Wazuh 4.14.11's Windows rule files, in the order Wazuh loads them (file names sort that way).
WAZUH_RULESET = tuple(
    DatasetFile("wazuh", f"ruleset/rules/{name}", sha256)
    for name, sha256 in (
        ("0575-win-base_rules.xml", "8dade6bd635f7b701878c6b31bc07d1b99169bdd66f106d665252309bd67843f"),
        ("0580-win-security_rules.xml", "134ee598dd7897f3f3a056272c13bafe9ab6b69620b272cab292b9853f7a5602"),
        ("0590-win-system_rules.xml", "016986ca249c8b73b4f553013140fe62b847fb14c080d0a45ba9dcad448f6664"),
        ("0595-win-sysmon_rules.xml", "29f3cd9499cb1e6a732e5d5755cad87df3e3b6fe2442a990c5e591360202dfc5"),
        ("0800-sysmon_id_1.xml", "d478d50a55f9d12381ecdfd61d76c676c2fa289d4e7a4b7edd6830526386bf44"),
        ("0810-sysmon_id_3.xml", "4c9d45a9a8581b1089638009ca58c8bb7291484a94cc4c14d42d98b8d6878cce"),
        ("0830-sysmon_id_11.xml", "ee76389c429df9e70f01f4c05ed11b07292340665ce651d19d6e6eadb77ee77b"),
        ("0840-win_event_channel.xml", "8676f2e41aa148d0e1990a3e37487236f0b4208ba61ace50ca473670fe700add"),
        ("0860-sysmon_id_13.xml", "6c44c2dd039f3669b36184661a54268aec6d900b75fb30c119d8d26f1a770748"),
        ("0915-win-powershell_rules.xml", "b358b3c4dd597fde075e7749401feff78728431f9e24c77a3c01399cac10739f"),
    )
)
# 55 MB. soc_engine.mitre extracts the small committed subset mitre-attack/attack-subset.json.
ATTACK_BUNDLE = DatasetFile(
    "attack",
    "enterprise-attack/enterprise-attack-20.1.json",
    "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5",
)
ALL_DOWNLOADS = MANIFEST + WAZUH_RULESET + (ATTACK_BUNDLE,)  # + on tuples joins them


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_valid(dataset: DatasetFile) -> bool:
    """True if the file is already present with the expected hash."""
    path = dataset.local_path
    return path.is_file() and sha256_of(path) == dataset.sha256


def download(dataset: DatasetFile) -> None:
    """Download one file and check its hash; only a verified file is moved into place."""
    target = dataset.local_path
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    request = urllib.request.Request(dataset.url, headers={"User-Agent": "soc-engine-datasets"})
    with urllib.request.urlopen(request, timeout=60) as response:
        partial.write_bytes(response.read())
    # Re-read from disk: if antivirus removed or changed the file, this fails or mismatches.
    actual = sha256_of(partial)
    if actual != dataset.sha256:
        partial.unlink(missing_ok=True)
        raise ValueError(f"SHA-256 mismatch: expected {dataset.sha256}, got {actual}")
    partial.replace(target)


def main() -> int:
    failures = 0
    for dataset in ALL_DOWNLOADS:
        name = f"{dataset.source}/{dataset.local_path.name}"
        if is_valid(dataset):
            print(f"ok (already present)   {name}")
            continue
        try:
            download(dataset)
            print(f"downloaded + verified  {name}")
        except (OSError, ValueError) as error:  # network errors are OSErrors too
            failures += 1
            print(f"FAILED {name}: {error}", file=sys.stderr)
    if failures:
        print("If Windows Security flagged a file, stop and check its Protection history.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
