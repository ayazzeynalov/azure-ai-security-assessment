import ipaddress
import json

from evidence import HERE
from public_sources import source_status

DATA = HERE / "stage4"
RESULTS = {True: "supported", False: "contradicted", None: "insufficient_evidence"}


def rows(name):
    return [json.loads(line) for line in (DATA / name).read_text().splitlines()]


def documents(case):
    source_index = {row["id"]: row for row in json.loads((DATA / "sources.json").read_text())["sources"]}
    mapping = {"nsg": ["S4_NSG", "S4_PATH", "S4_EFFECTIVE"], "storage": ["S4_TLS", "S4_TLS_CONFIG"],
               "logging": ["S4_LOG"], "historical": ["S4_NSG", "S4_EFFECTIVE"], "context": ["S4_RISK"]}
    import hashlib
    index = {row["id"]: row for row in rows("documents.jsonl")}
    result = []
    for key in mapping.get(case["family_id"], []):
        doc = dict(index[key])
        source = source_index[doc["source_id"]]
        if source["sha256"] != doc["source_sha256"]:
            raise ValueError("Source hash metadata differs")
        doc["source_status"] = source_status(HERE / source["file"], doc["source_sha256"])
        if hashlib.sha256(doc["text"].encode()).hexdigest() != doc["text_sha256"]:
            raise ValueError("Document text changed")
        doc["project_template_action"] = {
            "S4_NSG": "If broad administrative access is confirmed, restrict its sources.",
            "S4_PATH": "Verify the associated NIC and subnet rules before changing access.",
            "S4_EFFECTIVE": "Review applicable effective security and admin rules.",
            "S4_TLS": "Check the snapshot date and current TLS enforcement.",
            "S4_TLS_CONFIG": "If needed, require TLS1_2 after checking client compatibility.",
            "S4_LOG": "If required collection is missing, enable resource-log categories and a destination.",
            "S4_RISK": "Confirm exposure and business impact with the resource owner.",
        }[key]
        result.append(doc)
    return result


def port_matches(value, port):
    if value in {"*", "Any"}:
        return True
    parts = str(value).split("-")
    if len(parts) not in {1, 2} or not all(p.isdigit() for p in parts):
        raise ValueError("Unsupported port")
    low, high = int(parts[0]), int(parts[-1])
    if not 0 <= low <= high <= 65535:
        raise ValueError("Invalid port range")
    return low <= port <= high


def address_matches(value, address):
    if value in {"*", "Any"}:
        return True
    network = ipaddress.ip_network(value, strict=False)
    return ipaddress.ip_address(address) in network


def matches(rule, flow):
    if rule["direction"] != "Inbound" or rule["protocol"].lower() not in {"tcp", "*", "any"}:
        return False
    for field, query in [("sourceAddressPrefix", "source"), ("destinationAddressPrefix", "destination")]:
        values = rule.get(field + "es", [rule.get(field, "*")])
        if not any(address_matches(value, flow[query]) for value in values):
            return False
    for field, query in [("sourcePortRange", "source_port"), ("destinationPortRange", "destination_port")]:
        if not any(port_matches(value, flow[query]) for value in rule.get(field + "s", [rule.get(field, "*")])):
            return False
    return True


def nsg_check(config):
    if config.get("complete") is not True or not config.get("association") or not config.get("flow"):
        return None
    layers = config.get("layers", [config.get("securityRules", [])])
    if not layers:
        return None
    decisions = []
    for layer in layers:
        inbound = [rule for rule in layer if rule["direction"] == "Inbound"]
        priorities = [rule["priority"] for rule in inbound]
        if len(set(priorities)) != len(priorities):
            return None
        permitted = False
        for rule in sorted(inbound, key=lambda rule: rule["priority"]):
            if matches(rule, config["flow"]):
                if rule["access"] not in {"Allow", "Deny"}:
                    return None
                permitted = rule["access"] == "Allow"
                break
        decisions.append(permitted)
    return all(decisions)


def logging_check(config):
    state = config.get("diagnostic_logging")
    settings = config.get("diagnosticSettings")
    enabled = None
    if isinstance(settings, list) and config.get("complete") is True:
        enabled = any(log.get("enabled") is True and any(setting.get(key) for key in
                      ["workspaceId", "storageAccountId", "eventHubAuthorizationRuleId"])
                      for setting in settings for log in setting.get("logs", []))
    if state in {"enabled", "disabled"}:
        declared = state == "enabled"
        return None if enabled is not None and enabled != declared else not declared
    return None if enabled is None else not enabled


def configuration_result(case):
    config = case.get("configuration") or {}
    try:
        family = case["family_id"]
        if family == "nsg":
            outcome = nsg_check(config)
        elif family == "storage":
            value = config.get("minimumTlsVersion")
            outcome = None if value not in {"TLS1_0", "TLS1_1", "TLS1_2"} else value != "TLS1_2"
        elif family == "logging":
            outcome = logging_check(config)
        else:
            outcome = None
    except (ValueError, KeyError, TypeError):
        outcome = None
    return RESULTS[outcome]
