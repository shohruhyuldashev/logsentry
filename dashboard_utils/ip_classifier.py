"""Accurate IP-address classification for the LogSentry dashboard.

The dashboard must be able to tell a documentation-range address
(``203.0.113.x``) from an RFC1918 private address (``192.168.x.x``), and both
from a loopback or link-local address.  Python's ``ipaddress.is_global`` only
answers "public or not", so this module resolves the specific security-relevant
category explicitly.

No geolocation, ASN, reputation or threat-intelligence enrichment is performed
or implied here.  "Public" only means *globally routable*: it is not a claim
that the address is malicious.
"""

from __future__ import annotations

import ipaddress
from typing import Dict, Tuple

__all__ = ["classify_ip", "CLASSIFICATION_ORDER", "IP_FAMILIES"]

# Ordered (key, label, networks).  First match wins.  The networks in this
# table do not overlap, but keeping specific ranges first makes the intent
# explicit and the code easy to audit.
_CATEGORIES: Tuple[Tuple[str, str, Tuple[str, ...]], ...] = (
    ("loopback", "Loopback", ("127.0.0.0/8", "::1/128")),
    ("link_local", "Link-local", ("169.254.0.0/16", "fe80::/10")),
    ("multicast", "Multicast", ("224.0.0.0/4", "ff00::/8")),
    ("documentation", "Documentation / testing", (
        "192.0.2.0/24",        # TEST-NET-1
        "198.51.100.0/24",     # TEST-NET-2
        "203.0.113.0/24",      # TEST-NET-3
        "2001:db8::/32",       # IPv6 documentation prefix
    )),
    ("private", "Private (RFC1918)", (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )),
    ("private", "Private (unique local)", ("fc00::/7",)),
    ("cgnat", "Shared address space (CGNAT)", ("100.64.0.0/10",)),
    ("benchmark", "Benchmarking (reserved)", ("198.18.0.0/15",)),
    ("reserved", "Reserved (IETF protocol)", ("192.0.0.0/24",)),
    ("reserved", "Reserved (future use)", ("240.0.0.0/4",)),
    ("reserved", "Unspecified / this network", ("0.0.0.0/8", "::/128")),
    ("reserved", "IPv4-mapped IPv6", ("::ffff:0:0/96",)),
)

# Precomputed (network, key, label) list for a fast linear scan.
_TABLE = [
    (ipaddress.ip_network(network), key, label)
    for key, label, networks in _CATEGORIES
    for network in networks
]

# Stable display order for filters / legends.
CLASSIFICATION_ORDER = [
    "public", "private", "documentation", "loopback", "link_local",
    "multicast", "cgnat", "benchmark", "reserved", "other", "invalid",
]

# One-line labels per key (used for a compact legend).
IP_FAMILIES: Dict[str, str] = {
    "public": "Public / global",
    "private": "Private (RFC1918 / ULA)",
    "documentation": "Documentation / testing",
    "loopback": "Loopback",
    "link_local": "Link-local",
    "multicast": "Multicast",
    "cgnat": "Shared (CGNAT)",
    "benchmark": "Benchmarking",
    "reserved": "Reserved",
    "other": "Other non-global",
    "invalid": "Invalid / unknown",
}


def classify_ip(value: str) -> Dict[str, object]:
    """Classify *value* and return ``{"key", "label", "is_global"}``.

    ``key`` is one of the entries in :data:`CLASSIFICATION_ORDER`; ``label`` is
    the human-readable text; ``is_global`` is a bool (True only for globally
    routable addresses).  Malformed input returns ``key == "invalid"`` rather
    than raising.
    """
    text = str(value).strip()
    if not text:
        return {"key": "invalid", "label": IP_FAMILIES["invalid"], "is_global": False}
    # Normalise the same way LogSentry does: drop brackets and IPv6 zone ids,
    # and collapse IPv4-mapped IPv6 back to IPv4 for consistent classification.
    candidate = text.strip("[]").split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return {"key": "invalid", "label": IP_FAMILIES["invalid"], "is_global": False}
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped

    for network, key, label in _TABLE:
        if address in network:
            return {"key": key, "label": label, "is_global": False}

    if address.is_global:
        return {"key": "public", "label": IP_FAMILIES["public"], "is_global": True}

    return {"key": "other", "label": IP_FAMILIES["other"], "is_global": False}
