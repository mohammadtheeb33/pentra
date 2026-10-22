"""The one label-normalization layer: original label → binary class and attack family.

Every dataset keeps its original label next to the normalized values. The tables are
explicit and closed: an unknown label is an error, never silently benign or malicious.
``LABEL_MAP_VERSION`` changes whenever a table changes; ``label_map_sha256`` lets a
manifest prove which tables were used.
"""

import hashlib
import json
from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from ml.datasets.benchmarks.common import DatasetError

LABEL_MAP_VERSION: Final = "label-map-v1"
BENIGN_FAMILY: Final = "benign"

# NSL-KDD: the four classic families of the 1998 DARPA attack taxonomy, covering every
# attack name of KDDTrain+ and KDDTest+.
_NSL_KDD_FAMILIES: Final[dict[str, tuple[str, ...]]] = {
    "dos": (
        "apache2",
        "back",
        "land",
        "mailbomb",
        "neptune",
        "pod",
        "processtable",
        "smurf",
        "teardrop",
        "udpstorm",
    ),
    "probe": ("ipsweep", "mscan", "nmap", "portsweep", "saint", "satan"),
    "r2l": (
        "ftp_write",
        "guess_passwd",
        "httptunnel",
        "imap",
        "multihop",
        "named",
        "phf",
        "sendmail",
        "snmpgetattack",
        "snmpguess",
        "spy",
        "warezclient",
        "warezmaster",
        "worm",
        "xlock",
        "xsnoop",
    ),
    "u2r": ("buffer_overflow", "loadmodule", "perl", "ps", "rootkit", "sqlattack", "xterm"),
}
NSL_KDD_FAMILY: Final[Mapping[str, str]] = MappingProxyType(
    {
        "normal": BENIGN_FAMILY,
        **{name: family for family, names in _NSL_KDD_FAMILIES.items() for name in names},
    }
)

# CICIDS-2017 MachineLearningCVE labels. The web-attack labels contain U+FFFD in the
# public CSV files (the original en dash was lost in an encoding round trip); both forms
# are accepted and mapped identically.
_WEB = ("Brute Force", "XSS", "Sql Injection")
CICIDS_FAMILY: Final[Mapping[str, str]] = MappingProxyType(
    {
        "BENIGN": BENIGN_FAMILY,
        "Bot": "bot",
        "DDoS": "ddos",
        "DoS GoldenEye": "dos",
        "DoS Hulk": "dos",
        "DoS Slowhttptest": "dos",
        "DoS slowloris": "dos",
        "FTP-Patator": "brute_force",
        "SSH-Patator": "brute_force",
        "Heartbleed": "heartbleed",
        "Infiltration": "infiltration",
        "PortScan": "portscan",
        **{f"Web Attack \ufffd {kind}": "web_attack" for kind in _WEB},
        **{f"Web Attack \u2013 {kind}": "web_attack" for kind in _WEB},
    }
)

# ADIS lab scenarios (``ml.datasets.lab_scenarios``): the scenario is the family.
LAB_FAMILY: Final[Mapping[str, str]] = MappingProxyType(
    {
        "benign": BENIGN_FAMILY,
        "brute_force": "brute_force",
        "password_spray": "password_spray",
        "port_scan": "port_scan",
        "exfiltration": "exfiltration",
    }
)

_TABLES: Final[Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {"nsl_kdd": NSL_KDD_FAMILY, "cicids2017": CICIDS_FAMILY, "adis_lab_v1": LAB_FAMILY}
)


def normalize(dataset_id: str, label: str) -> tuple[int, str]:
    """``(binary, family)`` of an original label: 0 benign, 1 malicious.

    Raises:
        DatasetError: The label is not in the dataset's table (the value is not quoted).
    """
    table = _TABLES.get(dataset_id)
    if table is None:
        raise DatasetError("unknown dataset")
    family = table.get(label)
    if family is None:
        raise DatasetError(f"a label outside the {dataset_id} vocabulary")
    return (0 if family == BENIGN_FAMILY else 1), family


def label_map_sha256() -> str:
    """Fingerprint of every table, so a manifest names the exact normalization used."""
    payload = {name: dict(sorted(table.items())) for name, table in sorted(_TABLES.items())}
    return hashlib.sha256(
        json.dumps(
            {"version": LABEL_MAP_VERSION, "tables": payload}, sort_keys=True, ensure_ascii=True
        ).encode()
    ).hexdigest()
