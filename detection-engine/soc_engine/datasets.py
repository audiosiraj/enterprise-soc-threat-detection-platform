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
    for dataset in MANIFEST:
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
