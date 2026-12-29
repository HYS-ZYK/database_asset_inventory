import dataclasses
import re

from .. import models
from . import base_detector


@dataclasses.dataclass
class SampleValuePattern:
	"""
	@brief Regular expression rule applied to bounded column samples.
	"""

	rule_identifier: str = ""
	category_name: str = ""
	severity: models.RiskSeverity = models.RiskSeverity.MEDIUM
	pattern_text: str = ""
	confidence_score: float = 0.85


DEFAULT_SAMPLE_VALUE_PATTERNS: tuple[SampleValuePattern, ...] = (
	SampleValuePattern(
		rule_identifier="SAMPLE.CONTACT.CHINA_MOBILE",
		category_name="CONTACT",
		severity=models.RiskSeverity.HIGH,
		pattern_text=r"(?<!\d)1[3-9]\d{9}(?!\d)",
		confidence_score=0.90,
	),
	SampleValuePattern(
		rule_identifier="SAMPLE.CONTACT.EMAIL",
		category_name="CONTACT",
		severity=models.RiskSeverity.MEDIUM,
		pattern_text=r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
		confidence_score=0.92,
	),
	SampleValuePattern(
		rule_identifier="SAMPLE.IDENTIFIER.CHINA_ID_18",
		category_name="IDENTIFIER",
		severity=models.RiskSeverity.HIGH,
		pattern_text=r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![\dXx])",
		confidence_score=0.95,
	),
	SampleValuePattern(
		rule_identifier="SAMPLE.NETWORK.IPV4",
		category_name="NETWORK",
		severity=models.RiskSeverity.LOW,
		pattern_text=r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)",
		confidence_score=0.70,
	),
)


class SampleValueDetector(base_detector.BaseDetector):
	"""
	@brief Scans sampled column values for PII, contact, and network patterns.
	"""

	def __init__(
		self,
		patterns: tuple[SampleValuePattern, ...] = DEFAULT_SAMPLE_VALUE_PATTERNS,
		maximum_matches_per_column: int = 3,
	) -> None:
		"""
		@brief Compiles sample value regular expressions once at initialization.
		@param patterns Declarative sample rules.
		@param maximum_matches_per_column Cap on retained evidence per rule.
		"""

		self._compiled_rules: list[tuple[SampleValuePattern, re.Pattern[str]]] = []
		self._maximum_matches_per_column: int = max(1, maximum_matches_per_column)
		for pattern in patterns:
			compiled_regex: re.Pattern[str] = re.compile(pattern.pattern_text)
			self._compiled_rules.append((pattern, compiled_regex))

	def evaluate_column(
		self,
		column_metadata: models.ColumnMetadata,
		sample_values: list[str],
	) -> list[models.SensitivityFinding]:
		"""
		@brief Evaluates sampled strings for a single column and records masked evidence.
		@param column_metadata Metadata describing the column.
		@param sample_values Sampled string values from the column.
		@return List of matched SensitivityFinding instances.
		"""

		del column_metadata
		findings: list[models.SensitivityFinding] = []
		if not sample_values:
			return findings

		for pattern, compiled_regex in self._compiled_rules:
			matched_count: int = 0
			for raw_sample in sample_values:
				match_object: re.Match[str] | None = compiled_regex.search(raw_sample)
				if match_object is None:
					continue
				matched_text: str = match_object.group(0)
				evidence_text: str = _redact_matched_token(matched_text)
				finding_entry: models.SensitivityFinding = models.SensitivityFinding(
					rule_identifier=pattern.rule_identifier,
					category_name=pattern.category_name,
					severity=pattern.severity,
					source=models.DetectionSource.SAMPLE,
					masked_evidence=evidence_text,
					confidence_score=pattern.confidence_score,
				)
				findings = base_detector.merge_findings(findings, [finding_entry])
				matched_count += 1
				if matched_count >= self._maximum_matches_per_column:
					break
		return findings


def _redact_matched_token(raw_token: str) -> str:
	"""
	@brief Redacts a matched regex token before persisting it in reports.
	@param raw_token Matched substring from sample data.
	@return Partially masked token.
	"""

	cleaned_token: str = raw_token.strip()
	if "@" in cleaned_token:
		parts: list[str] = cleaned_token.split("@", maxsplit=1)
		local_part: str = parts[0]
		domain_part: str = parts[1]
		masked_local: str = local_part[:2] + "***" if len(local_part) >= 2 else "***"
		return f"{masked_local}@{domain_part}"
	if len(cleaned_token) >= 11 and cleaned_token.isdigit():
		return f"{cleaned_token[:3]}****{cleaned_token[-4:]}"
	if len(cleaned_token) >= 8:
		return f"{cleaned_token[:3]}***{cleaned_token[-2:]}"
	return "***"