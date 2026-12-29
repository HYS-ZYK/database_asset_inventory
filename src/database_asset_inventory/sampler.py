import dataclasses

from . import configuration
from . import connector
from . import models


@dataclasses.dataclass
class SamplingOutcome:
	"""
	@brief Result of sampling a single table.
	"""

	table_name: str = ""
	estimated_row_count: int = 0
	sampled_row_count: int = 0
	skipped_due_to_size: bool = False
	column_samples: dict[str, list[str]] = dataclasses.field(default_factory=dict)
	raw_column_samples: dict[str, list[str]] = dataclasses.field(default_factory=dict)
	warning_message: str = ""


def mask_sensitive_text(raw_text: str, redact_enabled: bool) -> str:
	"""
	@brief Masks potential phone numbers or email addresses in sample evidence.
	@param raw_text Truncated cell value.
	@param redact_enabled Whether redaction is active.
	@return Masked text or original text when redaction is disabled.
	"""

	if not redact_enabled or not raw_text:
		return raw_text
	normalized_text: str = raw_text.strip()
	if "@" in normalized_text and "." in normalized_text:
		parts: list[str] = normalized_text.split("@", maxsplit=1)
		local_part: str = parts[0]
		domain_part: str = parts[1]
		masked_local: str = local_part[:2] + "***" if len(local_part) >= 2 else "***"
		return f"{masked_local}@{domain_part}"
	digits_only: str = "".join(character for character in normalized_text if character.isdigit())
	if len(digits_only) == 11 and digits_only.startswith("1"):
		return f"{digits_only[:3]}****{digits_only[-4:]}"
	return normalized_text


def filter_columns_for_sampling(
	columns: list[models.ColumnMetadata],
	excluded_columns: list[str],
) -> list[models.ColumnMetadata]:
	"""
	@brief Filters out columns matching the configured exclusion list.
	@param columns Column metadata list for a table.
	@param excluded_columns Column names to skip (case-insensitive).
	@return Filtered list of ColumnMetadata entries.
	"""

	excluded_set: set[str] = {name.strip().lower() for name in excluded_columns if name.strip()}
	selected_columns: list[models.ColumnMetadata] = []
	for column_item in columns:
		normalized_name: str = column_item.column_name.strip().lower()
		if normalized_name not in excluded_set:
			selected_columns.append(column_item)
	return selected_columns


def collect_table_samples(
	database_connector: connector.DatabaseConnector,
	table_name: str,
	columns: list[models.ColumnMetadata],
	sampling_settings: configuration.SamplingSettings,
	filter_settings: configuration.FilterSettings,
	redact_enabled: bool,
) -> SamplingOutcome:
	"""
	@brief Collects bounded, truncated, and optionally masked column samples for one table.
	@param database_connector Connected DatabaseConnector instance.
	@param table_name Target table name.
	@param columns Table column metadata.
	@param sampling_settings Sampling limits and thresholds.
	@param filter_settings Column exclusion rules.
	@param redact_enabled Whether to mask PII-like strings in samples.
	@return SamplingOutcome containing per-column sample lists and diagnostics.
	"""

	outcome: SamplingOutcome = SamplingOutcome(table_name=table_name)
	estimated_rows: int = database_connector.estimate_row_count(table_name)
	outcome.estimated_row_count = estimated_rows

	active_columns: list[models.ColumnMetadata] = filter_columns_for_sampling(
		columns,
		filter_settings.excluded_columns,
	)
	column_names: list[str] = [item.column_name for item in active_columns]
	outcome.column_samples = {name: [] for name in column_names}
	outcome.raw_column_samples = {name: [] for name in column_names}

	if (
		sampling_settings.skip_tables_above_rows > 0
		and estimated_rows > sampling_settings.skip_tables_above_rows
	):
		outcome.skipped_due_to_size = True
		outcome.warning_message = (
			f"Skipped sampling table '{table_name}': estimated rows {estimated_rows} "
			f"exceeds threshold {sampling_settings.skip_tables_above_rows}."
		)
		return outcome

	if not column_names or sampling_settings.rows_per_table <= 0:
		return outcome

	sampled_rows: list[dict[str, str]] = database_connector.fetch_sample_rows(
		table_name=table_name,
		column_names=column_names,
		maximum_rows=sampling_settings.rows_per_table,
		maximum_cell_characters=sampling_settings.maximum_cell_characters,
	)
	outcome.sampled_row_count = len(sampled_rows)

	for row_dictionary in sampled_rows:
		for column_name in column_names:
			raw_value: str = row_dictionary.get(column_name, "")
			if not raw_value:
				continue
			outcome.raw_column_samples[column_name].append(raw_value)
			sanitized_value: str = mask_sensitive_text(raw_value, redact_enabled)
			outcome.column_samples[column_name].append(sanitized_value)

	return outcome