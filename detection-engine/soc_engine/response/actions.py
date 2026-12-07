"""The response actions a playbook may plan, and how their targets are found in an incident.

This is the only list of actions. Each one says what it would change, whether it is destructive
(it changes a system, so a person must approve it) and how to undo it. Phase 11 never carries
an action out: the dry-run executor only describes it. Real actions come in Phase 20, in the
lab, through a channel chosen then (Wazuh active response or remote management).
"""

import ipaddress
from dataclasses import dataclass

from soc_engine.rules.helpers import is_internal

SERVICE_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "-", ""}
SERVICE_DOMAINS = {"nt authority", "font driver host", "window manager"}


@dataclass(frozen=True)
class Action:
    name: str
    fields: tuple[str, ...]  # the target values it needs, e.g. ("host", "task")
    destructive: bool  # True: it changes a system, so a person must approve it
    does: str  # what it would do; {field} stands for the target's value
    rollback: str  # how to undo it
    reversible: bool = True

    def describe(self, target: dict[str, str]) -> str:
        # str.format(**target): {host} becomes target["host"]. Braces inside the values (log
        # text) are not read as placeholders, so a log value cannot change the sentence.
        return self.does.format(**target)

    def undo(self, target: dict[str, str]) -> str:
        return self.rollback.format(**target)


ACTIONS = {action.name: action for action in (
    Action("collect_evidence", ("host",), False,
           "export the incident's events, and the files and registry values they name, from {host} "
           "to the evidence store",
           "nothing to undo: collecting evidence only reads"),
    Action("disable_account", ("user",), True,
           "disable the account {user} and end its sessions",
           "enable the account {user} again and tell its owner"),
    Action("remove_group_member", ("host", "group", "member"), True,
           "remove {member} from the group {group} on {host}",
           "add {member} back to the group {group} on {host}"),
    Action("block_ip", ("ip",), True,
           "block traffic to and from {ip} at the firewall",
           "delete the firewall rule that blocks {ip}"),
    Action("isolate_host", ("host",), True,
           "isolate {host} from the network, keeping only the SOC's management connection",
           "end the isolation of {host}"),
    Action("stop_process", ("host", "process", "process_id"), True,
           "stop process {process_id} ({process}) on {host}",
           "a stopped process cannot be resumed: if it was legitimate, start the program again",
           reversible=False),
    Action("disable_task", ("host", "task"), True,
           "disable the scheduled task {task} on {host}, after exporting its definition",
           "enable the scheduled task {task} on {host} again"),
    Action("remove_autostart", ("host", "registry_key"), True,
           "delete the autostart value {registry_key} on {host}, after saving its data",
           "write the saved data back to {registry_key} on {host}"),
    Action("disable_service", ("host", "service"), True,
           "stop the service {service} on {host} and set it to disabled, after saving its settings",
           "restore the saved settings of the service {service} on {host} and start it"),
    Action("quarantine_file", ("host", "file"), True,
           "move {file} on {host} to quarantine, after hashing it",
           "move {file} on {host} back from quarantine"),
)}

# Selectors: where a playbook step finds its targets in an incident report, and the values each
# target has. An action step's selector must give exactly the values its action needs.
SELECTORS = {
    "incident_hosts": ("host",),
    "accounts": ("user",),
    "new_accounts": ("user",),
    "external_sources": ("ip",),
    "external_destinations": ("ip",),
    "processes": ("host", "process", "process_id"),
    "tasks": ("host", "task"),
    "autostarts": ("host", "registry_key"),
    "services": ("host", "service"),
    "files": ("host", "file"),
    "group_members": ("host", "group", "member"),
}
ENTITY_FOR = {  # selector -> the alert entity it reads (with the alert's host)
    "tasks": "task", "autostarts": "registry_key", "services": "service", "files": "file",
}


def is_service_account(account: str) -> bool:
    """SYSTEM and the other accounts Windows runs services as, and machine accounts (WS01$).
    Disabling one would break the host, not stop an attacker."""
    domain, _, name = account.rpartition("\\")  # rpartition: split at the last backslash
    name = name.strip()
    return name.lower() in SERVICE_ACCOUNTS or name.endswith("$") or domain.strip().lower() in SERVICE_DOMAINS


def addresses(value: object) -> list[str]:
    """The IP addresses in an entity value: "203.0.113.80", "10.0.0.5:443, 198.51.100.7:443" ..."""
    found = []
    for item in str(value or "").split(","):
        item = item.strip()
        if item.count(":") == 1:  # an IPv4 address with a port
            item = item.split(":")[0]
        try:
            found.append(str(ipaddress.ip_address(item)))
        except ValueError:
            continue  # a host name or "-": not an address
    return found


def find_targets(selector: str, report: dict) -> list[dict[str, str]]:
    """Every target of one kind in an incident report (Phase 9 dict), each once, in order."""
    if selector == "incident_hosts":
        targets = [{"host": endpoint["host"]} for endpoint in report["endpoints"]]
    elif selector == "accounts":
        targets = [{"user": user["account"]} for user in report["users"] if not is_service_account(user["account"])]
    else:
        targets = []
        for alert in report["alerts"]:
            targets += _from_entities(selector, alert["entities"])
    unique: list[dict[str, str]] = []
    for target in targets:
        if target not in unique:
            unique.append(target)
    return unique


def _from_entities(selector: str, entities: dict) -> list[dict[str, str]]:
    host = str(entities.get("host") or "an unknown host")
    if selector == "external_sources":
        return [{"ip": ip} for ip in addresses(entities.get("src_ip")) if not is_internal(ip)]
    if selector == "external_destinations":
        found = addresses(entities.get("dst_ip")) + addresses(entities.get("destinations"))
        return [{"ip": ip} for ip in found if not is_internal(ip)]
    if selector == "new_accounts":
        account = str(entities.get("new_account") or "")
        return [{"user": account}] if account and not is_service_account(account) else []
    if selector == "processes":
        if entities.get("process") and entities.get("process_id"):
            return [{"host": host, "process": str(entities["process"]), "process_id": str(entities["process_id"])}]
        return []
    if selector == "group_members":
        if entities.get("group") and entities.get("member"):
            return [{"host": host, "group": str(entities["group"]), "member": str(entities["member"])}]
        return []
    name = ENTITY_FOR[selector]
    return [{"host": host, name: str(entities[name])}] if entities.get(name) else []
