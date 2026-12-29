import dataclasses

from .. import models
from . import base_detector


@dataclasses.dataclass
class ColumnNamePattern:
	"""
	@brief Declarative keyword rule for column name and comment inspection.
	"""

	rule_identifier: str = ""
	category_name: str = ""
	severity: models.RiskSeverity = models.RiskSeverity.LOW
	keywords: tuple[str, ...] = ()
	confidence_score: float = 0.75


DEFAULT_COLUMN_NAME_PATTERNS: tuple[ColumnNamePattern, ...] = (
	ColumnNamePattern(
		rule_identifier="SCHEMA.CONTACT.MOBILE",
		category_name="CONTACT",
		severity=models.RiskSeverity.HIGH,
		keywords=("mobile", "phone", "cellphone", "telephone", "手机号", "手机", "电话"),
		confidence_score=0.85,
	),
	ColumnNamePattern(
		rule_identifier="SCHEMA.CONTACT.EMAIL",
		category_name="CONTACT",
		severity=models.RiskSeverity.MEDIUM,
		keywords=("email", "mail", "邮箱", "邮件"),
		confidence_score=0.85,
	),
	ColumnNamePattern(
		rule_identifier="SCHEMA.IDENTIFIER.NATIONAL_ID",
		category_name="IDENTIFIER",
		severity=models.RiskSeverity.HIGH,
		keywords=("id_card", "identity_number", "ssn", "passport", "身份证", "证件号"),
		confidence_score=0.90,
	),
	ColumnNamePattern(
		rule_identifier="SCHEMA.LOCATION.ADDRESS",
		category_name="LOCATION",
		severity=models.RiskSeverity.MEDIUM,
		keywords=("address", "home_address", "street", "住址", "地址"),
		confidence_score=0.80,
	),
	ColumnNamePattern(
		rule_identifier="SCHEMA.FINANCE.AMOUNT",
		category_name="FINANCE",
		severity=models.RiskSeverity.MEDIUM,
		keywords=("amount", "balance", "salary", "invoice", "payment", "金额", "余额", "薪资"),
		confidence_score=0.75,
	),
	ColumnNamePattern(
		rule_identifier="SCHEMA.SECURITY.SECRET",
		category_name="SECURITY",
		severity=models.RiskSeverity.HIGH,
		keywords=("password", "passwd", "secret", "token", "api_key", "密码", "密钥"),
		confidence_score=0.90,
	),
)


class ColumnNameDetector(base_detector.BaseDetector):
	"""
	@brief Detects potentially sensitive columns using naming heuristics.
	"""

	def __init__(
		self,
		patterns: tuple[ColumnNamePattern, ...] = DEFAULT_COLUMN_NAME_PATTERNS,
	) -> None:
		"""
		@brief Initializes the detector with a tuple of column name patterns.
		@param patterns Ordered keyword rules to apply.
		"""

		self._patterns: tuple[ColumnNamePattern, ...] = patterns

	def evaluate_column(
		self,
		column_metadata: models.ColumnMetadata,
		sample_values: list[str],
	) -> list[models.SensitivityFinding]:
		"""
		@brief Evaluates column_name and column_comment against configured patterns.
		@param column_metadata Metadata describing the column.
		@param sample_values Unused by schema-level name detector.
		@return List of matched SensitivityFinding instances.
		"""

		del sample_values
		findings: list[models.SensitivityFinding] = []
		normalized_name: str = column_metadata.column_name.strip().lower()
		normalized_comment: str = column_metadata.column_comment.strip().lower()
		combined_text: str = f"{normalized_name} {normalized_comment}".strip()
		if not combined_text:
			return findings

		for pattern in self._patterns:
			for keyword in pattern.keywords:
				normalized_keyword: str = keyword.strip().lower()
				if normalized_keyword and normalized_keyword in combined_text:
					finding_entry: models.SensitivityFinding = models.SensitivityFinding(
						rule_identifier=pattern.rule_identifier,
						category_name=pattern.category_name,
						severity=pattern.severity,
						source=models.DetectionSource.SCHEMA,
						masked_evidence=f"matched:{keyword}",
						confidence_score=pattern.confidence_score,
					)
					findings = base_detector.merge_findings(findings, [finding_entry])
					break
		return findings