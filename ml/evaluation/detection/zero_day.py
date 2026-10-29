"""Zero-day detection: attack categories the detectors never saw, thresholds from benign only.

Protocol (declared before any result was read; see docs/ZERO_DAY_EVALUATION_AR.md):

* Rows are assigned to FIT / VAL / TEST by the seeded hash bucket of their exact feature
  values (``ml.evaluation.detection.supervised``): identical rows never straddle a split.
  NSL-KDD's TEST is the official KDDTest+ (its own new attack types included).
* **Unsupervised** (no attack label is ever read for fitting): detectors are fitted on
  benign FIT rows; every attack is unseen by construction.
* **Leave-one-category-out (semi-supervised)**: for each attack category ``C``, a
  supervised XGBoost is trained on benign FIT rows and the FIT rows of every *other*
  category; ``C`` is unseen. Its score joins the unsupervised ensemble.
* Every threshold is a quantile of **benign VAL** scores (false-positive budget), never
  of an attack label. TEST is scored once per configuration.
* Metrics: zero-day recall per category (category ``C`` measured in the fold that held
  ``C`` out), row-weighted and macro; benign TEST FPR; F1.

Scores of different detectors become comparable through their benign-VAL percentile
``p`` and the evidence ``e = -log10(1 - p + 1/(n+1))``.

Development datasets: CICIDS2017 and NSL-KDD. Confirmation: CSE-CIC-IDS2018, run once
with the frozen configuration.
"""

import argparse
import itertools
import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, override

import numpy as np
import torch
import xgboost as xgb
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import QuantileTransformer

from ml.datasets.benchmarks import cidds_001, cse_cic_ids2018, unsw_nb15
from ml.datasets.benchmarks.prepare import public_root
from ml.evaluation.detection import windows
from ml.evaluation.detection.supervised import (
    CIC,
    CSE,
    NSL,
    Source,
    cached,
)
from ml.evaluation.detection.supervised import (
    SCHEMAS as PUBLISHED_SCHEMAS,
)
from packages.supervised import SupervisedModel, SupervisedParameters, TabularSchema

OUT: Final = Path("ml/experiments/zero_day_20261028")
SEED: Final = 20261028
PORT: Final = "Destination Port"


@dataclass(frozen=True)
class Roles:
    """Columns with a special meaning for the feature space and the signature."""

    port: str | None
    identifiers: tuple[str, ...]
    """Numeric fields that are identifiers, not magnitudes: rare values are grouped."""
    counts: tuple[str, ...]
    """Small packet counts are part of a flow's shape; larger counts are capped."""


CIC_ROLES: Final = Roles(
    PORT,
    ("Destination Port", "Init_Win_bytes_forward", "Init_Win_bytes_backward"),
    ("Total Fwd Packets", "Total Backward Packets"),
)
UNSW_ROLES: Final = Roles("dsport", ("dsport", "swin", "dwin"), ("Spkts", "Dpkts"))
CIDDS_ROLES: Final = Roles("dst_port", ("dst_port",), ("packets",))
ROLES: Final = {
    "nsl_kdd": Roles(None, (), ()),
    "cicids2017": CIC_ROLES,
    "cse_cic_ids2018": CIC_ROLES,
    "unsw_nb15": UNSW_ROLES,
    "unsw_nb15_ttl": UNSW_ROLES,
    "cidds_001": CIDDS_ROLES,
}
CATEGORY: Final[dict[str, dict[str, str]]] = {
    "cse_cic_ids2018": {
        "Benign": "benign",
        "DDOS attack-HOIC": "ddos",
        "DDOS attack-LOIC-UDP": "ddos",
        "DDoS attacks-LOIC-HTTP": "ddos",
        "DoS attacks-Hulk": "dos",
        "DoS attacks-GoldenEye": "dos",
        "DoS attacks-Slowloris": "dos",
        "DoS attacks-SlowHTTPTest": "dos",
        "SSH-Bruteforce": "brute_force",
        "FTP-BruteForce": "brute_force",
        "Brute Force -Web": "web_attack",
        "Brute Force -XSS": "web_attack",
        "SQL Injection": "web_attack",
        "Bot": "bot",
        "Infilteration": "infiltration",
    }
}
"""CSE-CIC-IDS2018 labels grouped into categories (the others already are)."""
CAPS: Final = {"fit_benign": 300_000, "fit_attack": 80_000, "val_benign": 150_000}
BUDGETS: Final = (0.01, 0.02, 0.04)
"""Benign-VAL false-positive budgets; 0.04 is the headline (target FPR < 5 %)."""


# ---------------------------------------------------------------------------- data


@dataclass
class Part:
    """Rows of one split: raw numeric, categorical, category and original label."""

    numeric: NDArray[np.float32]
    categorical: NDArray[np.str_]
    category: NDArray[np.str_]
    label: NDArray[np.str_]
    origin: NDArray[np.int64] | None = None
    """``source position << 32 | row`` in the cached source file (for window context)."""

    def take(self, index: NDArray[np.int64]) -> "Part":
        """The rows at ``index``."""
        return Part(
            self.numeric[index],
            self.categorical[index],
            self.category[index],
            self.label[index],
            None if self.origin is None else self.origin[index],
        )

    def __len__(self) -> int:
        """Number of rows."""
        return len(self.category)


def _category(dataset: str, labels: NDArray[np.str_]) -> NDArray[np.str_]:
    mapping = CATEGORY.get(dataset)
    if mapping is None:
        return labels
    return np.asarray([mapping[str(v)] for v in labels], dtype=np.str_)


def _cap(part: Part, caps: dict[str, int], salt: int) -> Part:
    rng = np.random.default_rng(SEED + salt)
    chosen = []
    for name in np.unique(part.category):
        rows = np.flatnonzero(part.category == name)
        cap = caps["benign"] if name == "benign" else caps["attack"]
        chosen.append(rng.choice(rows, min(cap, len(rows)), replace=False))
    return part.take(np.sort(np.concatenate(chosen)))


CORRECTED_SOURCE: Final = "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"
CORRECTION: Final = "cicids2017-infiltration-portscan-v1"
"""Known CICIDS2017 label error (Engelen et al., 2021): the internal port scan run by the
infected host on the infiltration afternoon is labelled BENIGN. Its SYN probes have a
shape that appears in no other day's benign traffic (window 1024, at most 2 forward and
1 backward packet, reset reply; 970 rows over 956 ports). With ``corrected`` they become
``portscan``; reports state which labels were used."""


def _correct(
    source: Source, numeric: NDArray[np.float32], category: NDArray[np.str_]
) -> NDArray[np.str_]:
    if source.dataset != "cicids2017" or source.name != CORRECTED_SOURCE:
        return category
    names = list(PUBLISHED_SCHEMAS["cicids2017"][0])
    column = {
        n: numeric[:, names.index(n)]
        for n in (
            "Init_Win_bytes_forward",
            "Init_Win_bytes_backward",
            "Total Fwd Packets",
            "Total Backward Packets",
        )
    }
    scan = (
        (category == "benign")
        & (column["Init_Win_bytes_forward"] == 1024)
        & (column["Init_Win_bytes_backward"] == 0)
        & (column["Total Fwd Packets"] <= 2)
        & (column["Total Backward Packets"] <= 1)
    )
    return np.where(scan, "portscan", category).astype(np.str_)


CORRECTED: bool = False
"""Set by ``main --corrected``; read by ``load``."""


def load(
    dataset: str,
    sources: Sequence[Source],
    buckets: range | None,
    caps: dict[str, int] | None,
    salt: int,
) -> Part:
    """Rows of ``buckets`` (all rows when None), optionally capped per category."""
    parts = []
    for position, source in enumerate(sources):
        with np.load(cached(source)) as data:
            bucket = data["bucket"]
            rows = (
                np.arange(len(bucket))
                if buckets is None
                else np.flatnonzero((bucket >= buckets.start) & (bucket < buckets.stop))
            )
            labels = data["family"][rows]
            numeric = data["numeric"][rows]
            category = _category(dataset, labels)
            if CORRECTED:
                category = _correct(source, numeric, category)
            origin = (np.int64(position) << np.int64(32)) | rows.astype(np.int64)
            part = Part(numeric, data["categorical"][rows], category, labels, origin)
        parts.append(_cap(part, caps, salt) if caps else part)
    return Part(
        np.concatenate([p.numeric for p in parts]),
        np.concatenate([p.categorical for p in parts]),
        np.concatenate([p.category for p in parts]),
        np.concatenate([p.label for p in parts]),
        np.concatenate([p.origin for p in parts if p.origin is not None]),
    )


# ---------------------------------------------------------------- UNSW-NB15 sources


def _unsw(index: int, *, ttl: bool) -> Callable[..., Any]:
    def load() -> tuple[Any, Any, Any, Any]:
        parsed = unsw_nb15.parse_file(
            public_root() / unsw_nb15.SUBDIRECTORY / unsw_nb15.FILES[index]
        )
        keep = [
            unsw_nb15.NUMERIC_WITH_TTL.index(c)
            for c in (unsw_nb15.NUMERIC_WITH_TTL if ttl else unsw_nb15.NUMERIC)
        ]
        binary = (parsed.category != "benign").astype(np.int8)
        return parsed.numeric[:, keep], parsed.categorical, binary, parsed.category

    return load


UNSW: Final = tuple(
    Source("unsw_nb15", n, _unsw(i, ttl=False)) for i, n in enumerate(unsw_nb15.FILES)
)
UNSW_TTL: Final = tuple(
    Source("unsw_nb15_ttl", n, _unsw(i, ttl=True)) for i, n in enumerate(unsw_nb15.FILES)
)
SCHEMAS: Final = {
    **PUBLISHED_SCHEMAS,
    "unsw_nb15": (unsw_nb15.NUMERIC, unsw_nb15.CATEGORICAL),
    "unsw_nb15_ttl": (unsw_nb15.NUMERIC_WITH_TTL, unsw_nb15.CATEGORICAL),
    "cidds_001": (cidds_001.NUMERIC, cidds_001.CATEGORICAL),
}


def _cidds(index: int) -> Callable[..., Any]:
    def load() -> tuple[Any, Any, Any, Any]:
        parsed = cidds_001.parse_file(
            public_root() / cidds_001.SUBDIRECTORY / cidds_001.FILES[index]
        )
        return parsed.numeric, parsed.categorical, parsed.binary, parsed.category

    return load


CIDDS: Final = tuple(Source("cidds_001", n, _cidds(i)) for i, n in enumerate(cidds_001.FILES))


# ------------------------------------------------------------------ stream context


def _cse_context(source: Source) -> windows.Context:
    path = public_root() / cse_cic_ids2018.SUBDIRECTORY / source.name
    header = ",".join(cse_cic_ids2018.HEADER)
    stamps: list[str] = []
    protocols: list[str] = []
    ports: list[int] = []
    with path.open(encoding="utf-8") as handle:
        handle.readline()
        for line in handle:
            text = line.rstrip("\r\n")
            if text == header:
                continue
            port, protocol, stamp = text.split(",", 3)[:3]
            ports.append(int(float(port)))
            protocols.append(protocol)
            stamps.append(stamp)
    unique, inverse = np.unique(np.asarray(stamps), return_inverse=True)
    seconds = np.asarray(
        [
            int(datetime.strptime(u, "%d/%m/%Y %H:%M:%S").replace(tzinfo=UTC).timestamp())
            for u in unique.tolist()
        ],
        dtype=np.int64,
    )
    port_array = np.asarray(ports, dtype=np.int64)
    return windows.Context(
        start=seconds[inverse],
        service=windows.service_codes(np.asarray(protocols, dtype=np.str_), port_array),
        port=port_array,
    )


def _unsw_context(source: Source) -> windows.Context:
    parsed = unsw_nb15.parse_file(public_root() / unsw_nb15.SUBDIRECTORY / source.name)
    port = parsed.numeric[:, unsw_nb15.NUMERIC_WITH_TTL.index("dsport")].astype(np.int64)
    protocol = parsed.categorical[:, unsw_nb15.CATEGORICAL.index("proto")]
    return windows.Context(
        start=parsed.start,
        service=windows.service_codes(protocol, port),
        port=port,
        source=windows.stable_codes(parsed.source_ip),
        destination=windows.stable_codes(parsed.destination_ip),
    )


def _cidds_context(source: Source) -> windows.Context:
    parsed = cidds_001.parse_file(public_root() / cidds_001.SUBDIRECTORY / source.name)
    return windows.Context(
        start=parsed.start,
        service=windows.service_codes(parsed.protocol, parsed.destination_port),
        port=parsed.destination_port,
        source=windows.stable_codes(parsed.source_ip),
        destination=windows.stable_codes(parsed.destination_ip),
    )


CONTEXTS: Final[dict[str, Callable[[Source], windows.Context]]] = {
    "cse_cic_ids2018": _cse_context,
    "unsw_nb15": _unsw_context,
    "unsw_nb15_ttl": _unsw_context,
    "cidds_001": _cidds_context,
}


def stream_context(source: Source) -> windows.Context:
    """The source file's context, parsed once and cached, row-aligned with ``cached``."""
    path = OUT / "cache" / "context" / source.dataset / f"{source.name}.npz"
    if not path.exists():
        context = CONTEXTS[source.dataset](source)
        path.parent.mkdir(parents=True, exist_ok=True)
        arrays = {
            k: v
            for k, v in (
                ("start", context.start),
                ("service", context.service),
                ("port", context.port),
                ("source", context.source),
                ("destination", context.destination),
            )
            if v is not None
        }
        np.savez_compressed(path, **arrays)  # type: ignore[arg-type]
    with np.load(path) as data:
        context = windows.Context(
            start=data["start"],
            service=data["service"],
            port=data["port"],
            source=data["source"] if "source" in data.files else None,
            destination=data["destination"] if "destination" in data.files else None,
        )
    with np.load(cached(source)) as data:
        if len(data["bucket"]) != len(context.start):
            raise ValueError(f"{source.name}: context and cached rows disagree")
    return context


@dataclass(frozen=True)
class Dataset:
    """Where FIT, VAL and TEST rows come from."""

    name: str
    train: tuple[Source, ...]
    test: tuple[Source, ...]
    fit: range
    val: range
    test_buckets: range | None


DATASETS: Final = {
    "nsl_kdd": Dataset("nsl_kdd", NSL[:1], NSL[1:], range(0, 80), range(80, 100), None),
    "cicids2017": Dataset("cicids2017", CIC, CIC, range(0, 60), range(60, 80), range(80, 100)),
    "cse_cic_ids2018": Dataset(
        "cse_cic_ids2018", CSE, CSE, range(0, 60), range(60, 80), range(80, 100)
    ),
    "unsw_nb15": Dataset("unsw_nb15", UNSW, UNSW, range(0, 60), range(60, 80), range(80, 100)),
    "unsw_nb15_ttl": Dataset(
        "unsw_nb15_ttl", UNSW_TTL, UNSW_TTL, range(0, 60), range(60, 80), range(80, 100)
    ),
    "cidds_001": Dataset("cidds_001", CIDDS, CIDDS, range(0, 60), range(60, 80), range(80, 100)),
}
WINDOWED: Final = frozenset(CONTEXTS)
"""Datasets whose flows carry time (and, for UNSW-NB15, addresses)."""


# ------------------------------------------------------------------- feature space


class Space:
    """Benign-fitted unsupervised feature space.

    Categorical columns and the destination port become their benign log-frequency
    (a port or service never seen in benign traffic is maximally unusual); numeric
    columns keep their values (+inf beyond any benign value, NaN as the benign median);
    then a quantile transform to a standard normal fitted on benign rows, clipped.
    """

    def __init__(self, dataset: str, benign: Part) -> None:
        numeric_names, categorical_names = SCHEMAS[dataset]
        port = ROLES[dataset].port
        self.port = numeric_names.index(port) if port in numeric_names else None
        self.frequencies: list[dict[str, float]] = []
        columns = [
            self._categorical_column(benign, i, fit=True) for i in range(len(categorical_names))
        ]
        if self.port is not None:
            ports = benign.numeric[:, self.port].astype(np.int64).astype(str)
            values, counts = np.unique(ports, return_counts=True)
            self.port_frequency = dict(zip(values.tolist(), np.log1p(counts).tolist(), strict=True))
        raw = self._raw(benign.numeric)
        self.median = np.nanmedian(np.where(np.isfinite(raw), raw, np.nan), axis=0)
        self.median = np.where(np.isfinite(self.median), self.median, 0.0)
        finite = np.where(np.isfinite(raw), raw, np.nan)
        self.high = np.nanmax(finite, axis=0)
        self.high = np.where(np.isfinite(self.high), self.high, 0.0)
        matrix = self._assemble(benign, columns)
        self.quantile = QuantileTransformer(
            n_quantiles=2000, output_distribution="normal", subsample=300_000, random_state=SEED
        ).fit(matrix)

    def _categorical_column(self, part: Part, index: int, *, fit: bool) -> NDArray[np.float64]:
        values = part.categorical[:, index]
        if fit:
            names, counts = np.unique(values, return_counts=True)
            self.frequencies.append(
                dict(zip(names.tolist(), np.log1p(counts).tolist(), strict=True))
            )
        table = self.frequencies[index]
        return np.asarray([table.get(str(v), 0.0) for v in values.tolist()], dtype=np.float64)

    def _raw(self, numeric: NDArray[np.float32]) -> NDArray[np.float64]:
        raw = numeric.astype(np.float64)
        if self.port is not None:
            raw = np.delete(raw, self.port, axis=1)
        return raw

    def _assemble(self, part: Part, columns: list[NDArray[np.float64]]) -> NDArray[np.float64]:
        raw = self._raw(part.numeric)
        raw = np.where(np.isposinf(raw), self.high * 10 + 1, raw)
        raw = np.where(np.isneginf(raw), -abs(self.high) * 10 - 1, raw)
        raw = np.where(np.isnan(raw), self.median, raw)
        extra = list(columns)
        if self.port is not None:
            ports = part.numeric[:, self.port].astype(np.int64).astype(str)
            extra.append(np.asarray([self.port_frequency.get(p, 0.0) for p in ports.tolist()]))
        return np.column_stack([raw, *extra]) if extra else raw

    def transform(self, part: Part) -> NDArray[np.float32]:
        """Rows of ``part`` in the benign quantile space."""
        columns = [
            self._categorical_column(part, i, fit=False) for i in range(part.categorical.shape[1])
        ]
        matrix = self._assemble(part, columns)
        out = np.empty(matrix.shape, dtype=np.float32)
        for start in range(0, len(matrix), 200_000):
            chunk = self.quantile.transform(matrix[start : start + 200_000])
            out[start : start + 200_000] = np.clip(chunk, -6, 6)
        return out


# ----------------------------------------------------------------------- detectors


class Detector:
    """Fit on benign rows of the quantile space; ``score`` is higher for more anomalous."""

    name = "detector"

    def fit(self, benign: NDArray[np.float32]) -> None:
        """Learn normal behavior from benign rows."""
        raise NotImplementedError

    def score(self, rows: NDArray[np.float32]) -> NDArray[np.float64]:
        """Anomaly score per row (higher is more anomalous)."""
        raise NotImplementedError


class Forest(Detector):
    """Isolation Forest (200 trees, 256 samples)."""

    name = "iforest"

    @override
    def fit(self, benign: NDArray[np.float32]) -> None:
        self.model = IsolationForest(n_estimators=200, max_samples=256, random_state=SEED).fit(
            benign
        )

    @override
    def score(self, rows: NDArray[np.float32]) -> NDArray[np.float64]:
        return np.asarray(-self.model.score_samples(rows), dtype=np.float64)


class Ecod(Detector):
    """Empirical tail evidence per feature, summed (ECOD-style, two-sided)."""

    name = "ecod"

    @override
    def fit(self, benign: NDArray[np.float32]) -> None:
        self.sorted = np.sort(benign, axis=0)

    @override
    def score(self, rows: NDArray[np.float64 | np.float32]) -> NDArray[np.float64]:
        n = len(self.sorted)
        total = np.zeros(len(rows))
        for j in range(rows.shape[1]):
            column = self.sorted[:, j]
            left = np.searchsorted(column, rows[:, j], side="right") / (n + 1)
            right = 1 - np.searchsorted(column, rows[:, j], side="left") / (n + 1)
            tail = np.clip(np.minimum(left, right), 1 / (n + 1), 1)
            total += -np.log(tail)
        return total


class Knn(Detector):
    """Mean distance to the k nearest of a benign reference sample (exact, chunked)."""

    name = "knn"

    def __init__(self, k: int = 10, reference: int = 25_000) -> None:
        self.k, self.size = k, reference

    @override
    def fit(self, benign: NDArray[np.float32]) -> None:
        rng = np.random.default_rng(SEED + 11)
        unique = np.unique(benign, axis=0)
        chosen = unique[rng.permutation(len(unique))[: self.size]]
        self.reference = torch.from_numpy(np.ascontiguousarray(chosen))

    @override
    def score(self, rows: NDArray[np.float32]) -> NDArray[np.float64]:
        out = np.empty(len(rows))
        with torch.no_grad():
            for start in range(0, len(rows), 2048):
                chunk = torch.from_numpy(np.ascontiguousarray(rows[start : start + 2048]))
                distance = torch.cdist(chunk, self.reference)
                nearest = torch.topk(distance, self.k, largest=False).values
                out[start : start + 2048] = nearest.mean(dim=1).numpy()
        return out


class Autoencoder(Detector):
    """Dense autoencoder on the quantile space; score = reconstruction MSE."""

    name = "autoencoder"

    @override
    def fit(self, benign: NDArray[np.float32]) -> None:
        torch.manual_seed(SEED)
        width = benign.shape[1]
        self.network = torch.nn.Sequential(
            torch.nn.Linear(width, 64),
            torch.nn.ReLU(),
            torch.nn.Linear(64, 24),
            torch.nn.ReLU(),
            torch.nn.Linear(24, 64),
            torch.nn.ReLU(),
            torch.nn.Linear(64, width),
        )
        data = torch.from_numpy(np.ascontiguousarray(benign))
        optimizer = torch.optim.Adam(self.network.parameters(), lr=1e-3)
        generator = torch.Generator().manual_seed(SEED)
        for _ in range(25):
            order = torch.randperm(len(data), generator=generator)
            for start in range(0, len(data), 1024):
                batch = data[order[start : start + 1024]]
                optimizer.zero_grad()
                loss = torch.mean((self.network(batch) - batch) ** 2)
                loss.backward()  # type: ignore[no-untyped-call]
                optimizer.step()
        self.network.eval()

    @override
    def score(self, rows: NDArray[np.float32]) -> NDArray[np.float64]:
        out = np.empty(len(rows))
        with torch.no_grad():
            for start in range(0, len(rows), 65_536):
                chunk = torch.from_numpy(np.ascontiguousarray(rows[start : start + 65_536]))
                out[start : start + 65_536] = torch.mean(
                    (self.network(chunk) - chunk) ** 2, dim=1
                ).numpy()
        return out


class Boundary(Detector):
    """XGBoost: benign rows versus synthetic rows with broken feature dependencies.

    Synthetic rows resample every column independently from the benign marginals (half)
    or uniformly over the clipped space (half): the classifier learns the boundary of
    joint benign behavior without any attack example.
    """

    name = "boundary"

    @override
    def fit(self, benign: NDArray[np.float32]) -> None:
        rng = np.random.default_rng(SEED + 23)
        n, width = benign.shape
        shuffled = np.column_stack([benign[rng.permutation(n), j] for j in range(width)])
        uniform = rng.uniform(-6, 6, size=(n // 2, width)).astype(np.float32)
        synthetic = np.concatenate([shuffled[: n // 2], uniform]).astype(np.float32)
        x = np.concatenate([benign, synthetic])
        y = np.r_[np.zeros(n, np.int8), np.ones(len(synthetic), np.int8)]
        split = rng.random(len(y)) < 0.9
        schema = TabularSchema(numeric=tuple(f"q{j}" for j in range(width)))
        self.model = SupervisedModel.fit(
            schema,
            x[split],
            y[split],
            x[~split],
            y[~split],
            model_version="boundary",
            parameters=SupervisedParameters(
                n_estimators=300, max_depth=6, n_jobs=8, balanced=False
            ),
        )

    @override
    def score(self, rows: NDArray[np.float32]) -> NDArray[np.float64]:
        return self.model.predict_proba(np.ascontiguousarray(rows, dtype=np.float32))


def detectors() -> list[Detector]:
    """The unsupervised detectors, in report order."""
    return [Forest(), Ecod(), Knn(reference=50_000), Autoencoder(), Boundary()]


class Signature:
    """Rarity of the combination of a flow's discrete fields in benign traffic.

    Fields: categorical columns, identifier fields (a value seen fewer than ``rare``
    times in benign is "rare", never seen is "unseen"), packet counts capped at 8, and
    every numeric column with at most ``discrete_max`` distinct benign values. The score
    is ``-log`` of the smoothed benign frequency of the full combination plus the mean of
    the same for every leave-one-field-out combination, so unseen combinations are
    graded by how many of their sub-combinations are unseen too.
    """

    name = "signature"

    def __init__(
        self,
        dataset: str,
        benign: Part,
        *,
        discrete_max: int = 16,
        rare: int = 50,
        min_support: float = 0.0,
        name: str = "signature",
    ) -> None:
        self.name = name
        numeric_names, categorical_names = SCHEMAS[dataset]
        self.counts = ROLES[dataset].counts
        identifiers = ROLES[dataset].identifiers
        self.fields: list[tuple[str, int, NDArray[Any], int]] = []
        for index, _ in enumerate(categorical_names):
            values, counts = np.unique(benign.categorical[:, index], return_counts=True)
            self.fields.append(("categorical", index, values, 1))
        for index, column in enumerate(numeric_names):
            numbers = self._numeric(benign.numeric[:, index], column)
            distinct, counts = np.unique(numbers, return_counts=True)
            if column in identifiers:
                self.fields.append(("numeric", index, distinct[counts >= rare], rare))
            elif column in self.counts or len(distinct) <= discrete_max:
                self.fields.append(("numeric", index, distinct, 1))
        self.names = [
            (categorical_names if kind == "categorical" else numeric_names)[i]
            for kind, i, _, _ in self.fields
        ]
        rng = np.random.default_rng(SEED + 31)
        self.multipliers = rng.integers(
            1, 2**63, size=len(self.fields), dtype=np.uint64
        ) | np.uint64(1)
        self.seen = [
            np.unique(self._numeric(benign.numeric[:, i], numeric_names[i]))
            if kind == "numeric"
            else np.unique(benign.categorical[:, i])
            for kind, i, _, _ in self.fields
        ]
        self.numeric_names = numeric_names
        codes = self._codes(benign)
        self.total = len(benign)
        # Contamination tolerance: a combination seen in fewer than this many baseline rows
        # is not trusted as normal (counts below it score as unseen).
        self.support = min_support * len(benign)
        self.tables = [self._table(h) for h in self._hashes(codes)]

    def _numeric(self, column: NDArray[Any], name: str) -> NDArray[np.float64]:
        values = np.nan_to_num(column.astype(np.float64), nan=-7e18, posinf=7e18, neginf=-7e18)
        return np.minimum(values, 8) if name in self.counts else values

    def _codes(self, part: Part) -> NDArray[np.int64]:
        codes = np.empty((len(part), len(self.fields)), dtype=np.int64)
        for f, (kind, index, kept, _) in enumerate(self.fields):
            values = (
                part.categorical[:, index]
                if kind == "categorical"
                else self._numeric(part.numeric[:, index], self.numeric_names[index])
            )
            position = np.searchsorted(kept, values)
            found = (position < len(kept)) & (kept[np.minimum(position, len(kept) - 1)] == values)
            seen_pos = np.searchsorted(self.seen[f], values)
            seen = (seen_pos < len(self.seen[f])) & (
                self.seen[f][np.minimum(seen_pos, len(self.seen[f]) - 1)] == values
            )
            codes[:, f] = np.where(found, position, np.where(seen, -2, -1))
        return codes

    def _hashes(self, codes: NDArray[np.int64]) -> list[NDArray[np.uint64]]:
        with np.errstate(over="ignore"):
            terms = (codes.astype(np.uint64) + np.uint64(3)) * self.multipliers
            full = terms.sum(axis=1, dtype=np.uint64)
            hashes = [full] + [full - terms[:, f] for f in range(len(self.fields))]
            mixed = []
            for h in hashes:
                h = h ^ (h >> np.uint64(31))
                h = h * np.uint64(0x9E3779B97F4A7C15)
                mixed.append(h ^ (h >> np.uint64(29)))
        return mixed

    @staticmethod
    def _table(h: NDArray[np.uint64]) -> tuple[NDArray[np.uint64], NDArray[np.int64]]:
        values, counts = np.unique(h, return_counts=True)
        return values, counts

    def key(self, part: Part) -> NDArray[np.uint64]:
        """The full-combination hash of each row (the window detectors' signature)."""
        return self._hashes(self._codes(part))[0]

    def score(self, part: Part) -> NDArray[np.float64]:
        """Rarity score per row of ``part`` (higher is rarer)."""
        hashes = self._hashes(self._codes(part))
        logs = []
        for (values, counts), h in zip(self.tables, hashes, strict=True):
            position = np.searchsorted(values, h)
            hit = (position < len(values)) & (values[np.minimum(position, len(values) - 1)] == h)
            count = np.where(hit, counts[np.minimum(position, len(values) - 1)], 0)
            count = np.where(count < self.support, 0, count)
            logs.append(-np.log((count + 0.5) / self.total))
        return np.asarray(logs[0] + np.mean(logs[1:], axis=0), dtype=np.float64)


# --------------------------------------------------------------------- calibration


class Evidence:
    """Maps a score to ``-log10(1 - p + 1/(n+1))`` with ``p`` its benign-VAL percentile."""

    def __init__(self, benign_scores: NDArray[np.float64]) -> None:
        self.reference = np.sort(benign_scores)

    def __call__(self, scores: NDArray[np.float64]) -> NDArray[np.float64]:
        """Evidence of each score."""
        n = len(self.reference)
        p = np.searchsorted(self.reference, scores, side="left") / n
        return -np.log10(1 - p + 1 / (n + 1))


def threshold(benign_val: NDArray[np.float64], budget: float) -> float:
    """Smallest value flagging at most ``budget`` of benign VAL rows (strictly above)."""
    return float(np.quantile(benign_val, 1 - budget, method="higher"))


def rates(
    flagged: NDArray[np.bool_], category: NDArray[np.str_], held_out: Sequence[str]
) -> dict[str, Any]:
    """Benign FPR and per-category detected/rows for ``held_out``."""
    benign = category == "benign"
    result: dict[str, Any] = {
        "fpr": float(flagged[benign].mean()),
        "benign_rows": int(benign.sum()),
    }
    result["recall"] = {
        str(c): {
            "rows": int(np.sum(category == c)),
            "detected": int(np.sum(flagged & (category == c))),
        }
        for c in held_out
        if np.any(category == c)
    }
    return result


def summarize(
    per_category: dict[str, dict[str, int]], fpr: float, benign_rows: int
) -> dict[str, Any]:
    """Row-weighted and macro recall, FPR and F1 over the given categories."""
    rows = sum(v["rows"] for v in per_category.values())
    detected = sum(v["detected"] for v in per_category.values())
    recall = detected / max(rows, 1)
    false_positives = fpr * benign_rows
    f1 = 2 * detected / max(2 * detected + false_positives + (rows - detected), 1)
    return {
        "recall_row_weighted": recall,
        "recall_macro": float(np.mean([v["detected"] / v["rows"] for v in per_category.values()])),
        "fpr": fpr,
        "f1": f1,
        "per_category": {k: round(v["detected"] / v["rows"], 4) for k, v in per_category.items()},
        "attack_rows": rows,
    }


# ------------------------------------------------------------------------ protocol


SHARES: Final = (0.125, 0.25, 0.5, 0.75)
"""Candidate shares of the false-positive budget for the supervised arm."""


def choose_share(
    name: str,
    fit: Part,
    val: Part,
    known: Sequence[str],
    arm_val: NDArray[np.float64],
    budget: float,
) -> tuple[float, dict[float, float]]:
    """Nested leave-one-out over the *known* categories only.

    For each known category K a small XGBoost is trained without K (and without the
    outer held-out category, already absent from ``known`` and excluded by the caller);
    the share maximizing the mean recall on K's VAL rows, OR-ed with the anomaly arm,
    estimates how well "known attacks" generalize to an unseen one.
    """
    numeric_names, categorical_names = SCHEMAS[name]
    benign_val = val.category == "benign"
    recalls: dict[float, list[float]] = {share: [] for share in SHARES}
    rng = np.random.default_rng(SEED + 41)
    for inner in known:
        if not np.any(val.category == inner) or not np.any(fit.category == inner):
            continue
        keep = (fit.category == "benign") | np.isin(fit.category, [c for c in known if c != inner])
        rows = np.flatnonzero(keep)
        benign_rows = rows[fit.category[rows] == "benign"]
        attack_rows = rows[fit.category[rows] != "benign"]
        if not len(attack_rows):
            continue
        sample = np.r_[
            rng.choice(benign_rows, min(100_000, len(benign_rows)), replace=False),
            attack_rows[rng.permutation(len(attack_rows))[:150_000]],
        ]
        train = fit.take(np.sort(sample))
        split = rng.random(len(train)) < 0.85
        schema = TabularSchema.fit(numeric_names, categorical_names, train.categorical)
        y = (train.category != "benign").astype(np.int8)
        x = schema.encode(train.numeric, train.categorical)
        if len(np.unique(y[split])) < 2 or len(np.unique(y[~split])) < 2:
            continue
        model = SupervisedModel.fit(
            schema,
            x[split],
            y[split],
            x[~split],
            y[~split],
            model_version="inner",
            parameters=SupervisedParameters(n_estimators=150, n_jobs=8),
        )
        p = model.predict_proba(schema.encode(val.numeric, val.categorical))
        evidence = Evidence(p[benign_val])(p)
        target = val.category == inner
        for share in SHARES:
            cut_x = threshold(evidence[benign_val], budget * share)
            cut_a = threshold(arm_val[benign_val], budget * (1 - share))
            flagged = (evidence > cut_x) | (arm_val > cut_a)
            recalls[share].append(float(np.mean(flagged[target])))
    means = {share: float(np.mean(v)) if v else 0.0 for share, v in recalls.items()}
    best = max(SHARES, key=lambda share: (means[share], -share))
    return best, means


STACK_SEED: Final = SEED + 51


def calibration_half(val: Part) -> NDArray[np.bool_]:
    """VAL rows reserved for thresholds (the stacker never trains on them)."""
    return np.random.default_rng(STACK_SEED).random(len(val)) >= 0.5


def stacked(
    ev_val: dict[str, NDArray[np.float64]],
    ev_test: dict[str, NDArray[np.float64]],
    x_val: NDArray[np.float64],
    x_test: NDArray[np.float64],
    val: Part,
    known: Sequence[str],
) -> tuple[NDArray[np.float64], NDArray[np.float64]]:
    """Frozen zero-day rule ``stack+supervised`` (fixed 2026-10-28 before the CSE run).

    A shallow XGBoost, monotone increasing in every input, learns from benign VAL rows
    of the training half and the VAL rows of the *known* categories how to weigh the
    unsupervised evidences. Its benign-percentile evidence is added to the supervised
    arm's; both percentiles come from the calibration half only. The held-out category
    contributes nothing: it is absent from ``known`` and from the supervised model.
    """
    names = sorted(ev_val)
    e_val = np.stack([ev_val[n] for n in names], axis=1)
    e_test = np.stack([ev_test[n] for n in names], axis=1)
    calibrate = calibration_half(val)
    benign = val.category == "benign"
    train = (benign & ~calibrate) | np.isin(val.category, list(known))
    y = (val.category[train] != "benign").astype(np.int8)
    weight = np.where(y == 1, 0.5 / max(int(y.sum()), 1), 0.5 / max(int((1 - y).sum()), 1))
    model = xgb.XGBClassifier(
        n_estimators=200,
        max_depth=3,
        learning_rate=0.1,
        monotone_constraints="(" + ",".join("1" * len(names)) + ")",
        tree_method="hist",
        n_jobs=8,
        random_state=SEED,
        verbosity=0,
    )
    model.fit(e_val[train], y, sample_weight=weight * len(y))
    s_val = model.predict_proba(e_val)[:, 1].astype(np.float64)
    s_test = model.predict_proba(e_test)[:, 1].astype(np.float64)
    reference = benign & calibrate
    stack_map, sup_map = Evidence(s_val[reference]), Evidence(x_val[reference])
    return stack_map(s_val) + sup_map(x_val), stack_map(s_test) + sup_map(x_test)


def _flag(evidence: dict[str, NDArray[np.float64]], members: Sequence[str]) -> NDArray[np.float64]:
    return np.asarray(np.max([evidence[m] for m in members], axis=0), dtype=np.float64)


def window_scores(
    spec: Dataset, signature: Signature, benign_fit: Part, *parts: Part
) -> tuple[dict[str, NDArray[np.float64]], ...]:
    """Window features (``windows``) of the rows of each part, from the full stream.

    Keys and windows are computed over every row of each source file (no label read);
    the signature and service baselines come from benign FIT rows only.
    """
    if spec.train != spec.test:
        raise ValueError("window context needs one stream for every split")
    contexts = [stream_context(source) for source in spec.train]
    keys: list[NDArray[np.uint64]] = []
    for source in spec.train:
        with np.load(cached(source)) as data:
            full = Part(data["numeric"], data["categorical"], data["family"], data["family"])
        step = 200_000
        keys.append(
            np.concatenate(
                [
                    signature.key(full.take(np.arange(s, min(s + step, len(full)))))
                    for s in range(0, len(full), step)
                ]
            )
        )

    def locate(part: Part) -> tuple[NDArray[np.int64], NDArray[np.int64]]:
        if part.origin is None:
            raise ValueError("rows without origin")
        return part.origin >> np.int64(32), part.origin & np.int64(0xFFFFFFFF)

    def gather(arrays: Sequence[NDArray[Any]], part: Part) -> NDArray[Any]:
        position, row = locate(part)
        out = np.empty(len(part), dtype=arrays[0].dtype)
        for p, array in enumerate(arrays):
            mask = position == p
            out[mask] = array[row[mask]]
        return out

    baseline = windows.Baseline.fit(
        gather(keys, benign_fit), gather([c.service for c in contexts], benign_fit)
    )
    per_source = [
        windows.features(context, key, baseline)
        for context, key in zip(contexts, keys, strict=True)
    ]
    names = list(per_source[0])
    return tuple(
        {n: gather([f[n] for f in per_source], part).astype(np.float64) for n in names}
        for part in parts
    )


def evaluate(name: str, *, lofo: bool = True, dump: Path | None = None) -> dict[str, Any]:
    """Unsupervised and leave-one-category-out results for one dataset."""
    spec = DATASETS[name]
    started = time.perf_counter()
    caps = {"benign": CAPS["fit_benign"], "attack": CAPS["fit_attack"]}
    fit = load(name, spec.train, spec.fit, caps, 1)
    val = load(name, spec.train, spec.val, {"benign": CAPS["val_benign"], "attack": 30_000}, 2)
    test = load(name, spec.test, spec.test_buckets, None, 3)
    benign_fit = fit.take(np.flatnonzero(fit.category == "benign"))
    space = Space(name, benign_fit)
    q_fit_benign = space.transform(benign_fit)
    q_val, q_test = space.transform(val), space.transform(test)
    val_benign = val.category == "benign"
    categories = sorted(c for c in np.unique(np.r_[fit.category, test.category]) if c != "benign")
    report: dict[str, Any] = {
        "dataset": name,
        "at": datetime.now(UTC).isoformat(),
        "rows": {"fit": len(fit), "val": len(val), "test": len(test)},
        "test_categories": {
            str(c): int(np.sum(test.category == c)) for c in np.unique(test.category)
        },
        "unsupervised": {},
    }
    ev_val: dict[str, NDArray[np.float64]] = {}
    ev_test: dict[str, NDArray[np.float64]] = {}
    supervised: dict[str, tuple[NDArray[np.float64], NDArray[np.float64]]] = {}

    def record(label: str, raw_val: NDArray[np.float64], raw_test: NDArray[np.float64]) -> None:
        mapper = Evidence(raw_val[val_benign])
        ev_val[label], ev_test[label] = mapper(raw_val), mapper(raw_test)

    for detector in detectors():
        t0 = time.perf_counter()
        detector.fit(q_fit_benign)
        record(detector.name, detector.score(q_val), detector.score(q_test))
        print(name, detector.name, f"{time.perf_counter() - t0:.0f}s", flush=True)  # noqa: T201
    signature = Signature(name, benign_fit)
    t0 = time.perf_counter()
    record(signature.name, signature.score(val), signature.score(test))
    report["signature_fields"] = signature.names
    print(name, signature.name, f"{time.perf_counter() - t0:.0f}s", flush=True)  # noqa: T201
    if name in WINDOWED:
        t0 = time.perf_counter()
        w_val, w_test = window_scores(spec, signature, benign_fit, val, test)
        for label in w_val:
            record(label, w_val[label], w_test[label])
        print(name, "windows", f"{time.perf_counter() - t0:.0f}s", flush=True)  # noqa: T201
    detector_names = sorted(ev_val)
    combos = {d: [d] for d in detector_names} | {"all_max": detector_names}
    for label, members in combos.items():
        s_val, s_test = _flag(ev_val, members), _flag(ev_test, members)
        report["unsupervised"][label] = {}
        for budget in BUDGETS:
            cut = threshold(s_val[val_benign], budget)
            measured = rates(s_test > cut, test.category, categories)
            report["unsupervised"][label][str(budget)] = summarize(
                measured["recall"], measured["fpr"], measured["benign_rows"]
            )
    if lofo:
        report["leave_one_category_out"] = lofo_folds(
            name, fit, val, test, categories, ev_val, ev_test, supervised
        )
    if dump is not None:
        dump.parent.mkdir(parents=True, exist_ok=True)
        arrays: dict[str, NDArray[Any]] = {
            "val_category": val.category,
            "test_category": test.category,
            **{f"val__{k}": v.astype(np.float32) for k, v in ev_val.items()},
            **{f"test__{k}": v.astype(np.float32) for k, v in ev_test.items()},
            **{f"supval__{k}": v[0].astype(np.float32) for k, v in supervised.items()},
            **{f"suptest__{k}": v[1].astype(np.float32) for k, v in supervised.items()},
        }
        np.savez_compressed(dump, **arrays)  # type: ignore[arg-type]
    report["seconds"] = round(time.perf_counter() - started, 1)
    return report


def select_arms(
    ev_val: dict[str, NDArray[np.float64]], val: Part, known: Sequence[str], budget: float
) -> tuple[list[str], float]:
    """The detector subset with the best macro recall on *known* categories in VAL.

    Every subset is combined by maximum evidence and thresholded on benign VAL at
    ``budget``. The held-out category is not in ``known``: its labels choose nothing.
    """
    benign = val.category == "benign"
    names = sorted(ev_val)
    best: tuple[float, list[str]] = (-1.0, [])
    for size in range(1, len(names) + 1):
        for members in itertools.combinations(names, size):
            score = _flag(ev_val, members)
            cut = threshold(score[benign], budget)
            recalls = [
                float(np.mean(score[val.category == c] > cut))
                for c in known
                if np.any(val.category == c)
            ]
            macro = float(np.mean(recalls)) if recalls else 0.0
            if macro > best[0] + 1e-9:
                best = (macro, list(members))
    return best[1], best[0]


def lofo_folds(
    name: str,
    fit: Part,
    val: Part,
    test: Part,
    categories: Sequence[str],
    ev_val: dict[str, NDArray[np.float64]],
    ev_test: dict[str, NDArray[np.float64]],
    supervised: dict[str, tuple[NDArray[np.float64], NDArray[np.float64]]],
) -> dict[str, Any]:
    """Per held-out category: XGBoost on the others OR a selected anomaly arm.

    ``supervised`` receives each fold's supervised evidence on VAL and TEST.
    """
    numeric_names, categorical_names = SCHEMAS[name]
    val_benign = val.category == "benign"
    folds: dict[str, Any] = {}
    variants = ("stacked", "combined", "combined_all_max", "supervised_only")
    calibrate = calibration_half(val) & val_benign
    collected: dict[str, dict[str, dict[str, dict[str, int]]]] = {
        v: {str(b): {} for b in BUDGETS} for v in variants
    }
    fold_fpr: dict[str, dict[str, list[float]]] = {
        v: {str(b): [] for b in BUDGETS} for v in variants
    }
    for held in categories:
        if not np.any(test.category == held):
            continue
        known = [c for c in categories if c != held]
        train = fit.take(np.flatnonzero(fit.category != held))
        stop = val.take(np.flatnonzero(val.category != held))
        schema = TabularSchema.fit(numeric_names, categorical_names, train.categorical)
        model = SupervisedModel.fit(
            schema,
            schema.encode(train.numeric, train.categorical),
            (train.category != "benign").astype(np.int8),
            schema.encode(stop.numeric, stop.categorical),
            (stop.category != "benign").astype(np.int8),
            model_version=f"lofo-{held}"[:64].replace(".", "_"),
            parameters=SupervisedParameters(n_jobs=8),
        )
        p_val = model.predict_proba(schema.encode(val.numeric, val.categorical))
        p_test = np.concatenate(
            [
                model.predict_proba(
                    schema.encode(test.numeric[s : s + 500_000], test.categorical[s : s + 500_000])
                )
                for s in range(0, len(test), 500_000)
            ]
        )
        mapper = Evidence(p_val[val_benign])
        x_val, x_test = mapper(p_val), mapper(p_test)
        supervised[held] = (x_val, x_test)
        z_val, z_test = stacked(ev_val, ev_test, x_val, x_test, val, known)
        mine = (test.category == "benign") | (test.category == held)
        folds[held] = {}
        # Legacy comparison arm: flow detectors only (window arms join ``stacked``).
        flow_ev = {k: v for k, v in ev_val.items() if not k.startswith("window_")}
        members, _ = select_arms(flow_ev, val, known, BUDGETS[-1] * 0.75)
        outer_fit = fit.take(np.flatnonzero(fit.category != held))
        share, share_recalls = choose_share(
            name, outer_fit, val, known, _flag(ev_val, members), BUDGETS[-1]
        )
        folds[held]["share"] = {"chosen": share, "inner_mean_recall": share_recalls}
        for budget in BUDGETS:
            key = str(budget)
            arm_budget = budget * (1 - share)
            members, known_macro = select_arms(flow_ev, val, known, arm_budget)
            cut_x = threshold(x_val[val_benign], budget * share)
            flagged_x = x_test > cut_x
            outcome: dict[str, NDArray[np.bool_]] = {}
            for variant, arm in (("combined", members), ("combined_all_max", sorted(ev_val))):
                a_val, a_test = _flag(ev_val, arm), _flag(ev_test, arm)
                cut_a = threshold(a_val[val_benign], arm_budget)
                outcome[variant] = flagged_x | (a_test > cut_a)
            outcome["supervised_only"] = x_test > threshold(x_val[val_benign], budget)
            outcome["stacked"] = z_test > threshold(z_val[calibrate], budget)
            folds[held][key] = {"selected_arms": members, "known_macro_recall_val": known_macro}
            for variant, flagged in outcome.items():
                measured = rates(flagged[mine], test.category[mine], [held])
                collected[variant][key][held] = measured["recall"][held]
                fold_fpr[variant][key].append(measured["fpr"])
                hit = measured["recall"][held]
                folds[held][key][variant] = {
                    "recall": hit["detected"] / hit["rows"],
                    "fpr": measured["fpr"],
                }
        print(name, "fold", held, json.dumps(folds[held]["0.04"]), flush=True)  # noqa: T201
    benign_rows = int(np.sum(test.category == "benign"))
    return {
        "folds": folds,
        **{
            variant: {
                k: summarize(v, float(np.mean(fold_fpr[variant][k])), benign_rows)
                | {"fpr_max_fold": max(fold_fpr[variant][k])}
                for k, v in collected[variant].items()
            }
            for variant in variants
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("datasets", nargs="+", choices=list(DATASETS))
    parser.add_argument("--tag", default="dev")
    parser.add_argument("--no-lofo", action="store_true")
    parser.add_argument("--corrected", action="store_true", help=f"apply {CORRECTION}")
    parser.add_argument("--dump", action="store_true", help="save evidence arrays for analysis")
    args = parser.parse_args(argv)
    global CORRECTED
    CORRECTED = args.corrected
    OUT.mkdir(parents=True, exist_ok=True)
    for name in args.datasets:
        dump = OUT / "cache" / f"{name}.{args.tag}.npz" if args.dump else None
        report = evaluate(name, lofo=not args.no_lofo, dump=dump)
        report["tag"] = args.tag
        report["labels"] = CORRECTION if args.corrected and name == "cicids2017" else "as published"
        path = OUT / f"{name}.{args.tag}.json"
        path.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")
        headline = {
            label: {
                k: round(report["unsupervised"][label]["0.04"][k], 4)
                for k in ("recall_row_weighted", "recall_macro", "fpr", "f1")
            }
            for label in report["unsupervised"]
        }
        print(name, "unsupervised@0.04", json.dumps(headline), flush=True)  # noqa: T201
        if "leave_one_category_out" in report:
            print(  # noqa: T201
                name,
                "lofo@0.04",
                json.dumps(report["leave_one_category_out"]["stacked"]["0.04"]),
                flush=True,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
