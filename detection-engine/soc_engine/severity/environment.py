"""What the scores need to know about the organisation: how important each host is and which
accounts are privileged. Loaded from a YAML file an analyst edits (config/environment.yml).

Severity uses it for the "asset criticality" and "privileged account" factors.
"""

from dataclasses import dataclass
from pathlib import Path

import yaml

from soc_engine.correlation.incidents import account_name

CRITICALITIES = ("normal", "high", "critical")
DEFAULT_ENVIRONMENT_PATH = Path(__file__).resolve().parents[2] / "config" / "environment.yml"
SETTINGS = {"assets", "privileged_accounts"}
ASSET_FIELDS = {"host", "criticality", "role"}


@dataclass(frozen=True)
class Asset:
    host: str
    criticality: str  # one of CRITICALITIES
    role: str  # what the host does, shown in the severity reason


def same_host(first: str, second: str) -> bool:
    """WS01 matches WS01.lab.local; two full names (with a domain) must match exactly."""
    first, second = first.lower(), second.lower()
    if first == second:
        return True
    if "." in first and "." in second:
        return False
    return first.split(".")[0] == second.split(".")[0]


@dataclass(frozen=True)
class Environment:
    """An empty Environment() means: no inventory, so every host is "normal", no one privileged."""

    assets: tuple[Asset, ...] = ()
    privileged_accounts: tuple[str, ...] = ()

    def asset(self, host: str | None) -> Asset | None:
        if not host:
            return None
        return next((asset for asset in self.assets if same_host(asset.host, host)), None)

    def is_privileged(self, account: str | None) -> bool:
        """Compared by account name without the domain, as correlation does."""
        name = account_name(account)
        return name is not None and name in {account_name(entry) for entry in self.privileged_accounts}


def load_environment(path: str | Path = DEFAULT_ENVIRONMENT_PATH) -> Environment:
    """Read and check an environment file. Raises ValueError saying what is wrong."""
    path = Path(path)
    try:
        with path.open(encoding="utf-8") as handle:
            # safe_load builds only plain data: dicts, lists, text and numbers. yaml.load can
            # build arbitrary Python objects (and run code) from a crafted file.
            data = yaml.safe_load(handle) or {}
    except yaml.YAMLError as error:
        raise ValueError(f"{path.name}: not valid YAML: {error}") from error

    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: expected the settings {', '.join(sorted(SETTINGS))}")
    unknown = set(data) - SETTINGS
    if unknown:
        raise ValueError(f"{path.name}: unknown setting(s): {', '.join(sorted(unknown))}")

    assets = []
    for number, entry in enumerate(data.get("assets") or [], start=1):
        if not isinstance(entry, dict) or not entry.get("host") or set(entry) - ASSET_FIELDS:
            raise ValueError(f"{path.name}: asset {number} must have a host, a criticality and a role only")
        criticality = str(entry.get("criticality", "")).lower()
        if criticality not in CRITICALITIES:
            raise ValueError(
                f"{path.name}: asset {entry['host']}: criticality must be one of {', '.join(CRITICALITIES)}"
            )
        assets.append(Asset(str(entry["host"]), criticality, str(entry.get("role") or "no role given")))

    accounts = data.get("privileged_accounts") or []
    if not isinstance(accounts, list) or not all(isinstance(account, str) and account.strip() for account in accounts):
        raise ValueError(f"{path.name}: privileged_accounts must be a list of account names")
    return Environment(tuple(assets), tuple(accounts))
