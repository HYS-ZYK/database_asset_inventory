import abc

from .. import models


class BaseDetector(abc.ABC):
	"""
	@brief Contract for schema-level or sample-level sensitivity detectors.
	"""

	@abc.abstractmethod
	def evaluate_column(
		self,
		column_metadata: models.ColumnMetadata,
		sample_values: list[str],
	) -> list[models.SensitivityFinding]:
		"""
		@brief Evaluates one column and its optional sample values for risk findings.
		@param column_metadata Metadata describing the target column.
		@param sample_values Truncated and optionally masked sample strings.
		@return List of SensitivityFinding matches.
		"""


def merge_findings(
	existing_findings: list[models.SensitivityFinding],
	additional_findings: list[models.SensitivityFinding],
) -> list[models.SensitivityFinding]:
	"""
	@brief Merges finding lists while deduplicating identical rule and evidence pairs.
	@param existing_findings Current findings list.
	@param additional_findings Newly detected findings to append.
	@return Deduplicated list of SensitivityFinding objects.
	"""

	merged_results: list[models.SensitivityFinding] = list(existing_findings)
	seen_keys: set[tuple[str, str, str]] = {
		(
			item.rule_identifier,
			str(item.source.value),
			item.masked_evidence,
		)
		for item in existing_findings
	}
	for candidate in additional_findings:
		deduplication_key: tuple[str, str, str] = (
			candidate.rule_identifier,
			str(candidate.source.value),
			candidate.masked_evidence,
		)
		if deduplication_key not in seen_keys:
			seen_keys.add(deduplication_key)
			merged_results.append(candidate)
	return merged_results