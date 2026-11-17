"""Registry adapters of the JSON detection artifacts of a network bundle (Step 2.11).

* ``novelty_baseline``: a :class:`~packages.fusion.novelty.NoveltyBaseline` of the
  version's feature set;
* ``fusion_calibration``: a :class:`~packages.fusion.calibration.FusionCalibration` of the
  version's network, whose measured models equal the version's ``calibrated_models``
  metadata (what :class:`~packages.model_registry.bundles.DetectorBundles` compares);
* ``known_threat`` (Step 2.13): a :class:`~packages.supervised.SupervisedModel` reading the
  version's feature set, with its operating point and recorded eligibility.

Both are network versions only: a lab baseline is pinned in settings (``v5``) instead.
"""

from pydantic import ValidationError

from packages.fusion.calibration import FusionCalibration
from packages.fusion.novelty import NoveltyBaseline
from packages.known_threat.model_input import schema_of
from packages.model_registry.domain import ModelVersion
from packages.model_registry.errors import CompatibilityError, IntegrityError
from packages.supervised import SupervisedArtifactError, SupervisedModel


class NoveltyBaselineValidator:
    """A clean baseline of the version's feature set and network."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Refuse anything but a baseline of this feature set, trained for a network."""
        if entry.model_type != "novelty_baseline" or entry.network_id is None:
            raise CompatibilityError("a novelty baseline version belongs to one network")
        try:
            baseline = NoveltyBaseline.model_validate_json(data)
        except ValidationError:
            raise IntegrityError("novelty baseline artifact is invalid") from None
        if baseline.feature_set_version != entry.feature_schema_version:
            raise IntegrityError("novelty baseline feature set disagrees with the registry")


class FusionCalibrationValidator:
    """A joint calibration of the version's network and the models it names."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Refuse a calibration of another network or of other models."""
        if entry.model_type != "fusion_calibration" or entry.network_id is None:
            raise CompatibilityError("a fusion calibration version belongs to one network")
        try:
            calibration = FusionCalibration.model_validate_json(data)
        except ValidationError:
            raise IntegrityError("fusion calibration artifact is invalid") from None
        if (
            calibration.network_id != entry.network_id
            or entry.metadata.get("calibrated_models") != calibration.calibrated_models
        ):
            raise IntegrityError("fusion calibration disagrees with its registry version")


class KnownThreatValidator:
    """A network's known-threat classifier: safe JSON booster of the version's feature set."""

    def validate(self, data: bytes, entry: ModelVersion) -> None:
        """Refuse a model of another feature set, without operating point or eligibility."""
        if entry.model_type != "known_threat" or entry.network_id is None:
            raise CompatibilityError("a known-threat version belongs to one network")
        try:
            model = SupervisedModel.from_bytes(data, expected_version=entry.version)
        except SupervisedArtifactError:
            raise IntegrityError("known-threat artifact is invalid") from None
        if model.metadata.schema_ != schema_of(entry.feature_schema_version):
            raise IntegrityError("known-threat columns disagree with the version's feature set")
        if model.metadata.operating_point is None:
            raise IntegrityError("known-threat model has no operating point")
        if not isinstance(entry.metadata.get("known_eligible"), bool):
            raise IntegrityError("known-threat version does not record its eligibility")
