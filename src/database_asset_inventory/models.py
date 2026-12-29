import dataclasses
import enum


class RiskSeverity(enum.Enum):
	"""
	@brief Severity rating for schema, relationship, or sample findings.
	"""

	HIGH = "high"
	MEDIUM = "medium"
	LOW = "low"
	INFORMATIONAL = "informational"


class DetectionSource(enum.Enum):
	"""
	@brief Origin layer that produced a finding.
	"""

	SCHEMA = "schema"
	SAMPLE = "sample"
	RELATIONSHIP = "relationship"


class DatabaseBackend(enum.Enum):
	"""
	@brief Supported relational database engines.
	"""

	SQLITE = "sqlite"
	POSTGRESQL = "postgresql"
	MYSQL = "mysql"


@dataclasses.dataclass
class ColumnMetadata:
	"""
	@brief Metadata describing one database column.
	"""

	table_name: str = ""
	column_name: str = ""
	data_type: str = ""
	is_nullable: bool = True
	column_key: str = ""
	column_comment: str = ""
	ordinal_position: int = 0


@dataclasses.dataclass
class ForeignKeyReference:
	"""
	@brief Foreign key relationship pointing from a source column to a target table column.
	"""

	source_column: str = ""
	target_table: str = ""
	target_column: str = ""
	constraint_name: str = ""


@dataclasses.dataclass
class SensitivityFinding:
	"""
	@brief Single classification or risk match attached to a column.
	"""

	rule_identifier: str = ""
	category_name: str = ""
	severity: RiskSeverity = RiskSeverity.INFORMATIONAL
	source: DetectionSource = DetectionSource.SCHEMA
	masked_evidence: str = ""
	confidence_score: float = 1.0


@dataclasses.dataclass
class TableAssetRecord:
	"""
	@brief Aggregated inventory record for a single database table.
	"""

	schema_name: str = ""
	table_name: str = ""
	business_domain: str = "unknown"
	estimated_row_count: int = 0
	sampled_row_count: int = 0
	columns: list[ColumnMetadata] = dataclasses.field(default_factory=list)
	foreign_keys: list[ForeignKeyReference] = dataclasses.field(default_factory=list)
	column_findings: dict[str, list[SensitivityFinding]] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class InventoryReport:
	"""
	@brief Complete inventory scan report.
	"""

	database_backend: DatabaseBackend = DatabaseBackend.SQLITE
	database_identifier: str = ""
	schema_fingerprint: str = ""
	rule_version: str = "1.0.0"
	generated_at_iso: str = ""
	table_records: list[TableAssetRecord] = dataclasses.field(default_factory=list)
	warnings: list[str] = dataclasses.field(default_factory=list)