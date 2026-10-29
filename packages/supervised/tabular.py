"""A frozen tabular input schema: numeric columns as-is, categories one-hot encoded.

Trees need no scaling. Non-finite numeric values become missing (NaN), which
gradient-boosted trees route explicitly; categories unseen in training become an
"unknown" indicator instead of failing or being silently dropped.
"""

from collections.abc import Sequence
from typing import Self

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, model_validator

UNKNOWN = "__unknown__"


class TabularSchema(BaseModel):
    """Column names, order and categorical vocabularies, fixed at training time."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    numeric: tuple[str, ...]
    categorical: tuple[str, ...] = ()
    vocabularies: tuple[tuple[str, ...], ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if len(self.vocabularies) != len(self.categorical):
            raise ValueError("one vocabulary per categorical column")
        if len(set(self.numeric) | set(self.categorical)) != len(self.numeric) + len(
            self.categorical
        ):
            raise ValueError("duplicate column names")
        if not self.numeric and not self.categorical:
            raise ValueError("schema without columns")
        return self

    @classmethod
    def fit(
        cls,
        numeric_names: Sequence[str],
        categorical_names: Sequence[str] = (),
        categorical: NDArray[np.str_] | None = None,
    ) -> Self:
        """Learn the category vocabularies from training rows only."""
        vocabularies: list[tuple[str, ...]] = []
        for index, _ in enumerate(categorical_names):
            if categorical is None:
                raise ValueError("categorical values are required for categorical columns")
            vocabularies.append(tuple(sorted(set(categorical[:, index].tolist()))))
        return cls(
            numeric=tuple(numeric_names),
            categorical=tuple(categorical_names),
            vocabularies=tuple(vocabularies),
        )

    @property
    def matrix_names(self) -> tuple[str, ...]:
        """Encoded column names, in matrix order."""
        names = list(self.numeric)
        for column, vocabulary in zip(self.categorical, self.vocabularies, strict=True):
            names.extend(f"{column}={value}" for value in vocabulary)
            names.append(f"{column}={UNKNOWN}")
        return tuple(names)

    def encode(
        self, numeric: NDArray[np.floating], categorical: NDArray[np.str_] | None = None
    ) -> NDArray[np.float32]:
        """Encode rows in schema order; the input columns must match the schema exactly."""
        values = np.asarray(numeric, dtype=np.float64)
        if values.ndim != 2 or values.shape[1] != len(self.numeric):
            raise ValueError("numeric columns do not match the schema")
        rows = values.shape[0]
        # float32 overflow and +-inf become missing; trees learn a direction for missing.
        limit = float(np.finfo(np.float32).max)
        values = np.where(np.isfinite(values) & (np.abs(values) <= limit), values, np.nan)
        columns: list[NDArray[np.float64]] = [values]
        if self.categorical:
            if categorical is None or categorical.shape != (rows, len(self.categorical)):
                raise ValueError("categorical columns do not match the schema")
            for index, vocabulary in enumerate(self.vocabularies):
                column = categorical[:, index]
                columns.append(
                    np.stack([column == value for value in vocabulary], axis=1).astype(np.float64)
                    if vocabulary
                    else np.zeros((rows, 0))
                )
                columns.append((~np.isin(column, vocabulary)).astype(np.float64)[:, None])
        return np.ascontiguousarray(np.concatenate(columns, axis=1), dtype=np.float32)
