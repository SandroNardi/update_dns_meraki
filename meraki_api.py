"""All Meraki Dashboard API operations for this application.

Handles:
- Client creation from MK_CSM_KEY or UI paste (in-memory only).
- Querying organizations and networks via Meraki SDK.
- Applying DNS settings to MX appliance VLANs or MS switch L3 DHCP interfaces.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path

import meraki
from meraki.api.appliance import Appliance
from meraki.api.switch import Switch

ENV_NAME = "MK_CSM_KEY"
APP_DIR = Path(__file__).resolve().parent
CHANGE_LOG = str(APP_DIR / "dhcp_changes.log")
# Meraki Dashboard API keys are 40 hex characters.
_KEY_SHAPE = re.compile(r"^[0-9a-fA-F]{40}$")
_ORG_ID = re.compile(r"^[0-9]{1,20}$")
_NETWORK_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

# Outcome of one network or one interface.
OK = "ok"
SKIP = "skip"
FAIL = "fail"

log = logging.getLogger("update_dns")

_lock = threading.Lock()
_dashboard = None
_from_paste = False
_ORG_NAME_CACHE = {}


class MissingKeyError(Exception):
    """No usable Dashboard API key is available."""


def _env_key():
    """Return MK_CSM_KEY when it has the shape of a Dashboard key, otherwise ''."""
    key = os.getenv(ENV_NAME, "").strip()
    return key if _KEY_SHAPE.fullmatch(key) else ""


def env_key_invalid():
    """True when MK_CSM_KEY is set but is not a 40-character hexadecimal key."""
    return bool(os.getenv(ENV_NAME, "").strip()) and not _env_key()


def has_key():
    """Check if a usable API key is available in memory or in the environment."""
    return _dashboard is not None or bool(_env_key())


def key_source():
    """Return whether the active key came from 'env', 'paste', or '' if none."""
    if _from_paste:
        return "paste"
    if _env_key():
        return "env"
    return ""


def set_pasted_key(api_key):
    """Validate and store a user-pasted key in process memory only."""
    global _dashboard, _from_paste
    key = str(api_key or "").strip()
    if not _KEY_SHAPE.fullmatch(key):
        raise ValueError("The API key must be 40 hexadecimal characters.")
    with _lock:
        if has_key():
            raise RuntimeError("An API key is already in use.")
        _dashboard = _make_dashboard(key)
        _from_paste = True
        _ORG_NAME_CACHE.clear()


def dashboard():
    """Get or initialize the shared meraki.DashboardAPI client singleton."""
    global _dashboard, _from_paste
    with _lock:
        if _dashboard is not None:
            return _dashboard
        key = _env_key()
        if not key:
            if env_key_invalid():
                raise MissingKeyError(
                    f"{ENV_NAME} is not a 40-character hexadecimal key. Paste a key in the page."
                )
            raise MissingKeyError(f"No API key. Set {ENV_NAME} or paste a key in the page.")
        _dashboard = _make_dashboard(key)
        _from_paste = False
        return _dashboard


def _make_dashboard(api_key):
    """Create a new Meraki SDK DashboardAPI client with safe retry defaults."""
    return meraki.DashboardAPI(
        api_key=api_key,
        suppress_logging=True,
        print_console=False,
        output_log=False,
        maximum_retries=5,
        wait_on_rate_limit=True,
    )


def parse_vlan_id(raw):
    """Validate and return a VLAN ID integer between 1 and 4094."""
    text = str(raw or "").strip()
    if not text.isdigit():
        raise ValueError("VLAN ID must be a number from 1 to 4094.")
    vlan_id = int(text)
    if not 1 <= vlan_id <= 4094:
        raise ValueError("VLAN ID must be a number from 1 to 4094.")
    return vlan_id


def parse_dns_servers(raw):
    """Validate comma-separated text into a list of IPv4 address strings."""
    parts = [item.strip() for item in str(raw or "").split(",")]
    parts = [item for item in parts if item]
    if not parts:
        raise ValueError("Enter at least one DNS server IPv4 address.")
    if len(parts) > 8:
        raise ValueError("Enter at most 8 DNS servers.")
    servers = []
    for item in parts:
        try:
            ip = ipaddress.IPv4Address(item)
        except ipaddress.AddressValueError:
            raise ValueError(f"Not an IPv4 address: {item}") from None
        servers.append(str(ip))
    return servers


def parse_target(raw):
    """Validate the selected target type ('mx' or 'ms')."""
    target = str(raw or "").strip().lower()
    if target not in ("mx", "ms"):
        raise ValueError("Select MX security appliance or MS switch.")
    return target


def parse_org_id(raw):
    """Validate numeric organization ID format."""
    org_id = str(raw or "").strip()
    if not _ORG_ID.fullmatch(org_id):
        raise ValueError("Organization id is not valid.")
    return org_id


def parse_network_ids(raw):
    """Validate the list of selected network IDs."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("Select at least one network.")
    if len(raw) > 500:
        raise ValueError("Too many networks in one run.")
    ids = []
    for item in raw:
        network_id = str(item or "").strip()
        if not _NETWORK_ID.fullmatch(network_id):
            raise ValueError("A network id is not valid.")
        ids.append(network_id)
    return ids


def list_organizations():
    """Fetch organizations accessible by the current API key."""
    rows = dashboard().organizations.getOrganizations()
    orgs = []
    for org in rows:
        org_id = str(org.get("id") or "")
        org_name = org.get("name") or org_id
        if org_id:
            _ORG_NAME_CACHE[org_id] = org_name
        orgs.append({"id": org_id, "name": org_name})
    return orgs


def get_organization_name(organization_id):
    """Fetch organization name by ID, using memory cache or a live lookup."""
    if not organization_id:
        return ""
    org_id = str(organization_id)
    if org_id in _ORG_NAME_CACHE:
        return _ORG_NAME_CACHE[org_id]
    try:
        org = dashboard().organizations.getOrganization(org_id)
        name = str(org.get("name") or org_id).strip()
        if name:
            _ORG_NAME_CACHE[org_id] = name
        return name
    except Exception:
        log.warning("Could not read the name of organization %s", org_id)
        return ""


def has_appliance_or_switch(product_types):
    """True when the network includes an MX appliance, an MS switch, or both."""
    types = set(product_types or [])
    return "appliance" in types or "switch" in types


def list_networks(organization_id):
    """Fetch networks that have an appliance and/or a switch, sorted by name."""
    org_id = parse_org_id(organization_id)
    rows = dashboard().organizations.getOrganizationNetworks(
        org_id,
        total_pages="all",
    )
    networks = []
    for net in rows:
        types = list(net.get("productTypes") or [])
        if not has_appliance_or_switch(types):
            continue
        networks.append(
            {
                "id": net["id"],
                "name": net.get("name") or net["id"],
                "productTypes": types,
                "tags": [str(tag) for tag in (net.get("tags") or [])],
            }
        )
    networks.sort(key=lambda item: item["name"].lower())
    return networks


MAX_TAGS = 50
MAX_TAG_LENGTH = 256


def parse_tags(raw):
    """Validate the tag filter: a list of tag strings. Empty or missing means no filter."""
    if raw is None or raw == []:
        return []
    if not isinstance(raw, list):
        raise ValueError("Tags must be a list.")
    if len(raw) > MAX_TAGS:
        raise ValueError(f"Select at most {MAX_TAGS} tags.")
    tags = []
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("A tag is not valid.")
        tag = item.strip()
        if not tag or len(tag) > MAX_TAG_LENGTH or any(ord(ch) < 32 for ch in tag):
            raise ValueError("A tag is not valid.")
        if tag not in tags:
            tags.append(tag)
    return tags


def parse_tag_match(raw):
    """'any' (network has at least one selected tag) or 'all' (network has every selected tag)."""
    match = str(raw or "any").strip().lower()
    if match not in ("any", "all"):
        raise ValueError("Tag match must be 'any' or 'all'.")
    return match


def networks_with_tags(networks, tags, match):
    """Keep networks whose tags equal the selected ones exactly (case-sensitive, whole tag)."""
    wanted = set(tags)
    if match == "all":
        return [net for net in networks if wanted <= set(net["tags"])]
    return [net for net in networks if wanted & set(net["tags"])]


def list_network_tags(organization_id):
    """Every tag used by an appliance or switch network in the organization, with a count."""
    counts = {}
    for net in list_networks(organization_id):
        for tag in set(net["tags"]):
            counts[tag] = counts.get(tag, 0) + 1
    return [
        {"tag": tag, "count": counts[tag]}
        for tag in sorted(counts, key=lambda item: (item.lower(), item))
    ]


def list_switch_serials_by_network(organization_id):
    """Map network id -> switch devices using the organization device list.

    getNetworkDevices does not return productType. getOrganizationDevices does.
    """
    org_id = parse_org_id(organization_id)
    rows = dashboard().organizations.getOrganizationDevices(
        org_id,
        productTypes=["switch"],
        total_pages="all",
    )
    by_net = {}
    for device in rows:
        network_id = device.get("networkId")
        serial = device.get("serial")
        if not network_id or not serial:
            continue
        by_net.setdefault(network_id, []).append(
            {"serial": serial, "name": device.get("name") or serial}
        )
    return by_net


def inventory_networks(organization_id, vlan_id, network_ids=None, on_item=None, tags=None, tag_match="any"):
    """GET DHCP for one VLAN on appliance/switch networks.

    network_ids (a refresh) limits the scan to those networks and ignores tags, because a tag
    may have changed since the first scan. Otherwise tags narrow the scan to matching networks.
    """
    org_id = parse_org_id(organization_id)
    vlan = parse_vlan_id(vlan_id)
    tags = parse_tags(tags)
    match = parse_tag_match(tag_match)
    networks = list_networks(org_id)
    if network_ids is not None:
        wanted = set(parse_network_ids(network_ids))
        networks = [net for net in networks if net["id"] in wanted]
    elif tags:
        networks = networks_with_tags(networks, tags, match)
        if not networks:
            raise ValueError(
                f"No appliance or switch network in this organization has {match} of the selected tags."
            )
    switches = list_switch_serials_by_network(org_id)
    results = []
    total = len(networks)
    for index, net in enumerate(networks, start=1):
        types = set(net["productTypes"])
        mx = {"status": "", "dns": ""}
        ms = {"status": "", "dns": ""}
        if "appliance" in types:
            mx = _scan_column(_mx_vlan_info, net["id"], vlan)
        if "switch" in types:
            ms = _scan_column(_ms_vlan_info, net["id"], vlan, switches.get(net["id"], []))
        row = {
            "network_id": net["id"],
            "name": net["name"],
            "tags": ", ".join(net["tags"]),
            "vlan_id": vlan,
            "mx_status": mx.get("status") or "",
            "mx_dns": mx.get("dns") or "",
            "ms_status": ms.get("status") or "",
            "ms_dns": ms.get("dns") or "",
            # True only when an Apply of that type would run fully on this network right now.
            "mx_eligible": bool(mx.get("eligible")),
            "ms_eligible": bool(ms.get("eligible")),
            "ok": True,
        }
        results.append(row)
        if on_item:
            on_item(index, total, row)
    return results


def _scan_column(read, *args):
    """Run one read-only scan. Any error becomes that column's status, never a failed scan."""
    try:
        return read(*args)
    except meraki.APIError as exc:
        return {"status": api_error_message(exc), "dns": ""}
    except Exception as exc:
        log.exception("Scan read failed")
        return {"status": f"read failed ({type(exc).__name__})", "dns": ""}


def apply_dns(network_ids, vlan_id, dns_servers, target, organization_id, on_item=None):
    """Update DHCP DNS across selected networks of one organization. Continues even if one fails."""
    vlan = parse_vlan_id(vlan_id)
    servers = parse_dns_servers(dns_servers if isinstance(dns_servers, str) else ",".join(dns_servers))
    kind = parse_target(target)
    ids = parse_network_ids(network_ids)
    org_id = parse_org_id(organization_id)
    org_name = get_organization_name(org_id)
    switches = list_switch_serials_by_network(org_id) if kind == "ms" else {}
    results = []
    total = len(ids)
    for index, network_id in enumerate(ids, start=1):
        name = network_id
        try:
            net = dashboard().networks.getNetwork(network_id)
            name = net.get("name") or network_id
            net_org = str(net.get("organizationId") or "")
            if net_org != org_id:
                result = _fail(
                    network_id,
                    name,
                    f"Network belongs to organization {net_org or 'unknown'}, not {org_id}. Nothing was changed.",
                )
            elif kind == "mx":
                result = _apply_mx(network_id, name, vlan, servers, org_id, org_name)
            else:
                result = _apply_ms(
                    network_id, name, vlan, servers, switches.get(network_id, []), org_id, org_name
                )
        except meraki.APIError as exc:
            result = _fail(network_id, name, api_error_message(exc))
        except Exception as exc:
            log.exception("Update of %s failed", network_id)
            result = _fail(network_id, name, f"The update failed ({type(exc).__name__}). Check Dashboard.")
        results.append(result)
        if on_item:
            on_item(index, total, result)
    return results


# Exact Dashboard values. Anything else is skipped, not rewritten.
MX_DHCP_SERVER = "Run a DHCP server"
MS_DHCP_SERVER = "dhcpServer"
MS_DNS_CUSTOM = "custom"


def _dns_lines(value):
    """DNS as a list of stripped strings. MX returns newline text, MS returns a list."""
    items = value if isinstance(value, list) else str(value or "").split("\n")
    return [str(item).strip() for item in items if str(item).strip()]


def _dns_already_set(current, wanted):
    """True when the live DNS already matches the request, in order."""
    return _dns_lines(current) == list(wanted)


def mx_specified_nameservers(dns):
    """True when dnsNameservers is already IPv4 addresses (specified name servers)."""
    parts = _dns_lines(dns)
    if not parts:
        return False
    try:
        for item in parts:
            ipaddress.IPv4Address(item)
    except ipaddress.AddressValueError:
        return False
    return True


def mx_vlan_ready(vlan):
    """True only if DHCP is exactly 'Run a DHCP server' and DNS is specified IPv4 servers."""
    handling = vlan.get("dhcpHandling")
    if handling != MX_DHCP_SERVER:
        return False, f"DHCP is {handling or 'not a server'} (need '{MX_DHCP_SERVER}')"
    if not mx_specified_nameservers(vlan.get("dnsNameservers")):
        return False, f"DNS is {vlan.get('dnsNameservers') or 'not set'} (need specified name servers)"
    return True, ""


def switch_put_body(current, servers):
    """GET of switch L3 DHCP with only dnsCustomNameservers changed.

    The switch PUT replaces the whole DHCP object, so every GET field is sent back.
    """
    if not isinstance(current, dict):
        raise ValueError("Current config was not an object.")
    body = copy.deepcopy(current)
    body["dnsCustomNameservers"] = list(servers)
    return body


def ms_dhcp_ready(dhcp):
    """True only if DHCP is exactly dhcpServer and DNS option is exactly custom."""
    mode = dhcp.get("dhcpMode")
    if mode != MS_DHCP_SERVER:
        return False, f"DHCP is {mode or 'off'} (need {MS_DHCP_SERVER})"
    option = dhcp.get("dnsNameserversOption")
    if option != MS_DNS_CUSTOM:
        return False, f"DNS is {option or 'not custom'} (need {MS_DNS_CUSTOM})"
    return True, ""


class _CaptureSession:
    """Stand-in SDK session: returns the PUT body the SDK would send instead of sending it."""

    _validate_kwargs = False
    _logger = None

    def put(self, metadata, resource, payload):
        return payload


def sdk_dropped_fields(sdk_class, method_name, *args, body):
    """Fields in body that this SDK version would silently leave out of the PUT."""
    sent = getattr(sdk_class(_CaptureSession()), method_name)(*args, **body)
    return sorted(set(body) - set(sent or {}))


def changed_fields(before, after, ignore):
    """Top-level keys whose value differs between two GETs, except the ignored key."""
    keys = set(before) | set(after)
    return sorted(key for key in keys if key != ignore and before.get(key) != after.get(key))


def verify_write(before, after, dns_key, servers):
    """Problems found by comparing the GET after a write with the GET before it."""
    if not isinstance(after, dict):
        return ["the config read after the write was not an object"]
    problems = []
    live = _dns_lines(after.get(dns_key))
    if live != list(servers):
        problems.append(f"{dns_key} reads back as {', '.join(live) or 'empty'}")
    changed = changed_fields(before, after, ignore=dns_key)
    if changed:
        problems.append("other fields changed: " + ", ".join(changed))
    return problems


def log_dhcp_change(event, change, before, planned=None, after=None, problems=None, error=None):
    """Append one JSON record to the change log. Returns False instead of raising on a file error.

    event is 'intent' (written before the PUT) or 'result' (written after it).
    """
    record = {
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": event,
        "organization_id": str(change.get("organization_id") or ""),
        "organization_name": str(change.get("organization_name") or ""),
        "title": change.get("title") or "",
        "before": before,
    }
    if planned is not None:
        record["planned"] = planned
    if after is not None:
        record["after"] = after
    if problems:
        record["problems"] = problems
    if error:
        record["error"] = error
    try:
        text = json.dumps(record, default=str, indent=2)
        with open(CHANGE_LOG, "a", encoding="utf-8") as handle:
            handle.write(text)
            handle.write("\n")
        return True
    except (OSError, TypeError, ValueError):
        log.exception("Could not write %s", CHANGE_LOG)
        return False


def _write_dns(change, before, body, put, read_after):
    """Log intent, PUT, GET again, verify, log result. Returns (status, detail).

    No PUT is sent unless the intent record was written first.
    """
    if not log_dhcp_change("intent", change, before, planned=body):
        return FAIL, f"could not write {Path(CHANGE_LOG).name}. Nothing was changed."
    # The page gets a short message; the change log gets the full error text.
    try:
        put()
    except meraki.APIError as exc:
        log_dhcp_change("result", change, before, error=api_error_message(exc, limit=None))
        return FAIL, api_error_message(exc)
    except Exception as exc:
        message = f"write outcome unknown ({type(exc).__name__}). Check Dashboard."
        log_dhcp_change("result", change, before, error=f"{message} {_full_error(exc)}")
        return FAIL, message
    try:
        after = read_after()
    except Exception as exc:
        message = f"DNS written but the config could not be read again ({type(exc).__name__}). Check Dashboard."
        log_dhcp_change("result", change, before, error=f"{message} {_full_error(exc)}")
        return FAIL, message
    problems = verify_write(before, after, change["dns_key"], change["servers"])
    logged = log_dhcp_change("result", change, before, after=after, problems=problems)
    if problems:
        status, detail = FAIL, "DNS written but check Dashboard: " + "; ".join(problems)
    else:
        status, detail = OK, "DNS set to " + ", ".join(change["servers"])
    if not logged:
        detail += f" ({Path(CHANGE_LOG).name} result entry could not be written)"
    return status, detail


def _apply_mx(network_id, name, vlan, servers, organization_id, organization_name):
    """GET this VLAN, skip unless it already uses specified DNS, PUT only dnsNameservers."""
    api = dashboard()
    try:
        before = api.appliance.getNetworkApplianceVlan(network_id, str(vlan))
    except meraki.APIError as exc:
        return _fail(network_id, name, f"Could not read MX VLAN {vlan}: {api_error_message(exc)}")
    if not isinstance(before, dict):
        return _fail(network_id, name, f"MX VLAN {vlan}: response was not an object.")

    ready, reason = mx_vlan_ready(before)
    if not ready:
        return _skip(network_id, name, f"MX VLAN {vlan}: {reason}")
    if _dns_already_set(before.get("dnsNameservers"), servers):
        return _ok(network_id, name, f"MX VLAN {vlan} already uses {', '.join(servers)}")

    # Send only the changed value. Sending back the GET (e.g. uplinks NAT overrides) is rejected.
    body = {"dnsNameservers": "\n".join(servers)}
    dropped = sdk_dropped_fields(Appliance, "updateNetworkApplianceVlan", network_id, str(vlan), body=body)
    if dropped:
        return _fail(network_id, name, f"MX VLAN {vlan}: the SDK would not send {', '.join(dropped)}. Nothing was changed.")
    change = {
        "title": f"MX {name} VLAN {vlan} ({network_id})",
        "organization_id": organization_id,
        "organization_name": organization_name,
        "dns_key": "dnsNameservers",
        "servers": list(servers),
    }
    status, detail = _write_dns(
        change,
        before,
        body,
        put=lambda: api.appliance.updateNetworkApplianceVlan(network_id, str(vlan), **body),
        read_after=lambda: api.appliance.getNetworkApplianceVlan(network_id, str(vlan)),
    )
    return _result(network_id, name, status, f"MX VLAN {vlan}: {detail}")


def vlans_not_enabled(exc):
    """True when Dashboard reports VLANs are disabled on this appliance network."""
    if getattr(exc, "status", None) != 400:
        return False
    text = str(getattr(exc, "message", None) or exc).lower()
    return "vlans are not enabled" in text


def _mx_vlan_info(network_id, vlan):
    """DHCP mode and DNS for one MX VLAN. Known 'VLANs not enabled' is a status, not a raw 400."""
    try:
        item = dashboard().appliance.getNetworkApplianceVlan(network_id, str(vlan))
    except meraki.APIError as exc:
        if vlans_not_enabled(exc):
            return {"status": "VLANs not enabled", "dns": ""}
        if getattr(exc, "status", None) == 404:
            return {"status": "VLAN not found", "dns": ""}
        return {"status": api_error_message(exc), "dns": ""}
    if not isinstance(item, dict):
        return {"status": "VLAN response was not an object", "dns": ""}
    handling = item.get("dhcpHandling") or "unknown"
    dns = ", ".join(_dns_lines(item.get("dnsNameservers")))
    eligible, _reason = mx_vlan_ready(item)
    return {"status": handling, "dns": dns, "eligible": eligible}


def _ms_vlan_info(network_id, vlan, switches):
    """DHCP mode and DNS for switch L3 interfaces on one VLAN."""
    api = dashboard()
    parts = []
    stacked_serials = set()
    try:
        stacks = api.switch.getNetworkSwitchStacks(network_id)
    except meraki.APIError as exc:
        return {"status": api_error_message(exc), "dns": ""}
    if not isinstance(stacks, list):
        return {"status": "stack list was not a list", "dns": ""}
    for stack in stacks:
        stack_id = stack.get("id")
        stacked_serials.update(stack.get("serials") or [])
        try:
            interfaces = api.switch.getNetworkSwitchStackRoutingInterfaces(network_id, stack_id)
        except meraki.APIError as exc:
            parts.append(_ms_part(f"stack {stack_id}", api_error_message(exc), ""))
            continue
        if not isinstance(interfaces, list):
            parts.append(_ms_part(f"stack {stack_id}", "interface list was not a list", ""))
            continue
        for iface in interfaces:
            if _iface_vlan(iface) != vlan:
                continue
            try:
                dhcp = api.switch.getNetworkSwitchStackRoutingInterfaceDhcp(
                    network_id, stack_id, iface.get("interfaceId")
                )
            except meraki.APIError as exc:
                parts.append(_ms_part(iface.get("name"), api_error_message(exc), ""))
                continue
            parts.append(_ms_part(iface.get("name"), _ms_mode(dhcp), _ms_dns(dhcp), _ms_eligible(dhcp)))
    for device in switches:
        serial = device.get("serial")
        if not serial or serial in stacked_serials:
            continue
        try:
            interfaces = api.switch.getDeviceSwitchRoutingInterfaces(serial)
        except meraki.APIError as exc:
            parts.append(_ms_part(device.get("name") or serial, api_error_message(exc), ""))
            continue
        if not isinstance(interfaces, list):
            parts.append(_ms_part(device.get("name") or serial, "interface list was not a list", ""))
            continue
        for iface in interfaces:
            if _iface_vlan(iface) != vlan:
                continue
            try:
                dhcp = api.switch.getDeviceSwitchRoutingInterfaceDhcp(serial, iface.get("interfaceId"))
            except meraki.APIError as exc:
                parts.append(_ms_part(iface.get("name"), api_error_message(exc), ""))
                continue
            parts.append(_ms_part(iface.get("name"), _ms_mode(dhcp), _ms_dns(dhcp), _ms_eligible(dhcp)))
    if not parts:
        return {"status": "no L3 interface", "dns": "", "eligible": False}
    return {
        "status": "; ".join(item["status"] for item in parts),
        "dns": "; ".join(item["dns"] for item in parts if item["dns"]),
        # Every interface on the VLAN must be editable, so an Apply cannot end partly skipped.
        "eligible": all(item["eligible"] for item in parts),
    }


def _ms_part(name, status, dns, eligible=False):
    label = name or "interface"
    return {"status": f"{label}: {status}", "dns": dns, "eligible": eligible}


def _ms_eligible(dhcp):
    """True when this switch interface DHCP passes the same exact check the write uses."""
    if not isinstance(dhcp, dict):
        return False
    ready, _reason = ms_dhcp_ready(dhcp)
    return ready


def _ms_mode(dhcp):
    if not isinstance(dhcp, dict):
        return "response was not an object"
    mode = dhcp.get("dhcpMode") or "unknown"
    if mode != MS_DHCP_SERVER:
        return mode
    option = dhcp.get("dnsNameserversOption") or "unknown"
    return f"{mode} {option}"


def _ms_dns(dhcp):
    if not isinstance(dhcp, dict):
        return ""
    if dhcp.get("dhcpMode") != MS_DHCP_SERVER:
        return ""
    if dhcp.get("dnsNameserversOption") != MS_DNS_CUSTOM:
        return ""
    return ", ".join(_dns_lines(dhcp.get("dnsCustomNameservers")))


def _apply_ms(network_id, name, vlan, servers, switches, organization_id, organization_name):
    """GET stack and standalone-switch L3 DHCP on this VLAN; fail if any PUT fails."""
    api = dashboard()
    org = (organization_id, organization_name)
    messages = []
    stacked_serials = set()

    try:
        stacks = api.switch.getNetworkSwitchStacks(network_id)
    except meraki.APIError as exc:
        return _fail(network_id, name, f"Could not read switch stacks: {api_error_message(exc)}")
    if not isinstance(stacks, list):
        return _fail(network_id, name, "Switch stack list was not a list.")

    for stack in stacks:
        stack_id = stack.get("id")
        stacked_serials.update(stack.get("serials") or [])
        try:
            interfaces = api.switch.getNetworkSwitchStackRoutingInterfaces(network_id, stack_id)
        except meraki.APIError as exc:
            return _fail(network_id, name, f"Could not read stack interfaces: {api_error_message(exc)}")
        if not isinstance(interfaces, list):
            return _fail(network_id, name, "Stack interface list was not a list.")
        hits = [iface for iface in interfaces if _iface_vlan(iface) == vlan]
        for iface in hits:
            messages.append(_update_stack_dhcp(network_id, stack_id, iface, servers, *org))

    for device in switches:
        serial = device.get("serial")
        if not serial or serial in stacked_serials:
            continue
        try:
            interfaces = api.switch.getDeviceSwitchRoutingInterfaces(serial)
        except meraki.APIError as exc:
            return _fail(network_id, name, f"Could not read switch {serial}: {api_error_message(exc)}")
        if not isinstance(interfaces, list):
            return _fail(network_id, name, f"Switch {serial} interface list was not a list.")
        hits = [iface for iface in interfaces if _iface_vlan(iface) == vlan]
        for iface in hits:
            messages.append(
                _update_device_dhcp(serial, device.get("name") or serial, iface, servers, *org)
            )

    return _combine_ms_results(network_id, name, vlan, messages)


def _combine_ms_results(network_id, name, vlan, messages):
    """Combine (status, text) per interface. A failed PUT fails the network; skips never hide it."""
    fails = [text for status, text in messages if status == FAIL]
    oks = [text for status, text in messages if status == OK]
    skips = [text for status, text in messages if status == SKIP]
    detail = "; ".join(fails + oks + skips)
    if fails:
        return _fail(network_id, name, detail)
    if oks:
        return _ok(network_id, name, detail)
    if skips:
        return _skip(network_id, name, detail)
    return _skip(network_id, name, f"No switch L3 interface on VLAN {vlan}.")


def _update_stack_dhcp(network_id, stack_id, iface, servers, organization_id="", organization_name=""):
    """Set custom DNS on a stack L3 interface. Returns (status, text)."""
    interface_id = iface.get("interfaceId")
    label = f"stack {stack_id} interface {iface.get('name') or interface_id}"
    return _write_ms_dhcp(
        label,
        f"MS {label} ({network_id})",
        servers,
        (organization_id, organization_name),
        "getNetworkSwitchStackRoutingInterfaceDhcp",
        "updateNetworkSwitchStackRoutingInterfaceDhcp",
        (network_id, stack_id, interface_id),
    )


def _update_device_dhcp(serial, device_name, iface, servers, organization_id="", organization_name=""):
    """Set custom DNS on a standalone switch L3 interface. Returns (status, text)."""
    interface_id = iface.get("interfaceId")
    label = f"{device_name} interface {iface.get('name') or interface_id}"
    return _write_ms_dhcp(
        label,
        f"MS {label} ({serial})",
        servers,
        (organization_id, organization_name),
        "getDeviceSwitchRoutingInterfaceDhcp",
        "updateDeviceSwitchRoutingInterfaceDhcp",
        (serial, interface_id),
    )


def _write_ms_dhcp(label, title, servers, org, get_method, update_method, args):
    """GET one switch interface DHCP, check it exactly, then PUT the full object with DNS changed."""
    api = dashboard()
    try:
        before = getattr(api.switch, get_method)(*args)
    except meraki.APIError as exc:
        return FAIL, f"{label}: could not read DHCP: {api_error_message(exc)}"
    if not isinstance(before, dict):
        return FAIL, f"{label}: DHCP response was not an object"
    ready, reason = ms_dhcp_ready(before)
    if not ready:
        return SKIP, f"{label}: {reason}"
    if _dns_already_set(before.get("dnsCustomNameservers"), servers):
        return OK, f"{label} already uses {', '.join(servers)}"

    body = switch_put_body(before, servers)
    dropped = sdk_dropped_fields(Switch, update_method, *args, body=body)
    if dropped:
        return FAIL, (
            f"{label}: this meraki SDK ({meraki.__version__}) would not send {', '.join(dropped)}, "
            "and the switch PUT replaces the whole DHCP object. Nothing was changed."
        )
    change = {
        "title": title,
        "organization_id": org[0],
        "organization_name": org[1],
        "dns_key": "dnsCustomNameservers",
        "servers": list(servers),
    }
    status, detail = _write_dns(
        change,
        before,
        body,
        put=lambda: getattr(api.switch, update_method)(*args, **body),
        read_after=lambda: getattr(api.switch, get_method)(*args),
    )
    return status, f"{label}: {detail}"


def _iface_vlan(iface):
    """Safely extract the integer VLAN ID from an interface object."""
    try:
        return int(iface.get("vlanId"))
    except (TypeError, ValueError, AttributeError):
        return None


def _result(network_id, name, status, detail):
    """Format an outcome dict for a network. status is OK, SKIP, or FAIL."""
    return {"network_id": network_id, "name": name, "status": status, "ok": status == OK, "detail": detail}


def _ok(network_id, name, detail):
    return _result(network_id, name, OK, detail)


def _skip(network_id, name, detail):
    return _result(network_id, name, SKIP, detail)


def _fail(network_id, name, detail):
    return _result(network_id, name, FAIL, detail)


def api_error_message(exc, limit=200):
    """Format a single-line error message from an APIError. limit=None keeps the full text."""
    status = getattr(exc, "status", None)
    message = str(getattr(exc, "message", None) or exc)
    message = message.replace("\n", " ").replace("\r", " ").strip()
    if limit is not None and len(message) > limit:
        message = message[:limit] + "..."
    if status:
        return f"HTTP {status}: {message}"
    return message


def _full_error(exc):
    """Full single-line text of any exception, for the change log."""
    if isinstance(exc, meraki.APIError):
        return api_error_message(exc, limit=None)
    text = str(exc).replace("\n", " ").replace("\r", " ").strip()
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__
