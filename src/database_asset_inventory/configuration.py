import dataclasses
import os
import pathlib
import tomllib

from . import models


@dataclasses.dataclass
class DatabaseConnectionSettings:
	"""
	@brief Connection settings for SQLite, PostgreSQL, or MySQL.
	"""

	backend: models.DatabaseBackend = models.DatabaseBackend.SQLITE
	sqlite_path: pathlib.Path = pathlib.Path("./fixtures/database_asset_fixture.sqlite3")
	host_name: str = "127.0.0.1"
	port_number: int = 5432
	database_name: str = "asset_fixture"
	schema_name: str = "public"
	user_name: str = ""
	password_value: str = ""
	connect_timeout_seconds: int = 10


@dataclasses.dataclass
class SamplingSettings:
	"""
	@brief Bounded sampling parameters and truncation limits.
	"""

	rows_per_table: int = 50
	statement_timeout_seconds: int = 5
	maximum_cell_characters: int = 256
	skip_tables_above_rows: int = 5000000


@dataclasses.dataclass
class FilterSettings:
	"""
	@brief Schema, table, column filters and business domain prefix mapping.
	"""

	included_schemas: list[str] = dataclasses.field(default_factory=list)
	excluded_tables: list[str] = dataclasses.field(default_factory=list)
	excluded_columns: list[str] = dataclasses.field(default_factory=list)
	domain_prefix_map: dict[str, str] = dataclasses.field(
		default_factory=lambda: {
			"production_": "production",
			"finance_": "finance",
			"research_": "research",
			"office_": "office",
			"prod_": "production",
			"fin_": "finance",
			"rd_": "research",
			"oa_": "office",
		}
	)


@dataclasses.dataclass
class OutputSettings:
	"""
	@brief Report output formats, directory, and redaction policy.
	"""

	output_directory: pathlib.Path = pathlib.Path("./reports")
	write_json_report: bool = True
	write_markdown_report: bool = True
	write_csv_summary: bool = False
	redact_samples: bool = True


@dataclasses.dataclass
class ApplicationConfiguration:
	"""
	@brief Top-level configuration object for the scanner.
	"""

	database: DatabaseConnectionSettings = dataclasses.field(
		default_factory=DatabaseConnectionSettings
	)
	sampling: SamplingSettings = dataclasses.field(default_factory=SamplingSettings)
	filters: FilterSettings = dataclasses.field(default_factory=FilterSettings)
	output: OutputSettings = dataclasses.field(default_factory=OutputSettings)
	rule_version: str = "1.0.0"


def resolve_environment_password(environment_variable_name: str) -> str:
	"""
	@brief Resolves a database password from an environment variable.
	@param environment_variable_name Target environment variable name.
	@return Resolved password string or empty string.
	"""

	resolved_password: str = ""
	cleaned_name: str = environment_variable_name.strip()
	if cleaned_name:
		resolved_password = os.environ.get(cleaned_name, "")
	return resolved_password


def parse_backend_name(raw_backend_name: str) -> models.DatabaseBackend:
	"""
	@brief Parses backend string into DatabaseBackend enum.
	@param raw_backend_name Raw backend name from configuration.
	@return Normalized DatabaseBackend value.
	@throws ValueError When backend name is not supported.
	"""

	normalized_name: str = raw_backend_name.strip().lower()
	if normalized_name == "sqlite":
		return models.DatabaseBackend.SQLITE
	if normalized_name in ("postgresql", "postgres"):
		return models.DatabaseBackend.POSTGRESQL
	if normalized_name == "mysql":
		return models.DatabaseBackend.MYSQL
	raise ValueError(f"Unsupported database backend: {raw_backend_name}")


def load_configuration_from_file(configuration_path: pathlib.Path) -> ApplicationConfiguration:
	"""
	@brief Loads ApplicationConfiguration from a TOML file.
	@param configuration_path Path to configuration.toml.
	@return Loaded ApplicationConfiguration instance.
	"""

	configuration_object: ApplicationConfiguration = ApplicationConfiguration()
	raw_bytes: bytes = configuration_path.read_bytes()
	parsed_document: dict[str, object] = tomllib.loads(raw_bytes.decode("utf-8"))

	database_section: dict[str, object] = _extract_section(parsed_document, "database")
	sampling_section: dict[str, object] = _extract_section(parsed_document, "sampling")
	filters_section: dict[str, object] = _extract_section(parsed_document, "filters")
	output_section: dict[str, object] = _extract_section(parsed_document, "output")

	backend_text: str = _read_string_value(database_section, "backend", "sqlite")
	configuration_object.database.backend = parse_backend_name(backend_text)
	sqlite_path_text: str = _read_string_value(
		database_section,
		"sqlite_path",
		"./fixtures/database_asset_fixture.sqlite3",
	)
	configuration_object.database.sqlite_path = pathlib.Path(sqlite_path_text)
	configuration_object.database.host_name = _read_string_value(
		database_section,
		"host_name",
		"127.0.0.1",
	)
	configuration_object.database.port_number = _read_integer_value(
		database_section,
		"port_number",
		5432,
	)
	configuration_object.database.database_name = _read_string_value(
		database_section,
		"database_name",
		"asset_fixture",
	)
	configuration_object.database.schema_name = _read_string_value(
		database_section,
		"schema_name",
		"public",
	)
	configuration_object.database.user_name = _read_string_value(
		database_section,
		"user_name",
		"",
	)

	password_environment_variable: str = _read_string_value(
		database_section,
		"password_environment_variable",
		"",
	)
	if password_environment_variable:
		configuration_object.database.password_value = resolve_environment_password(
			password_environment_variable
		)
	else:
		configuration_object.database.password_value = _read_string_value(
			database_section,
			"password_value",
			"",
		)

	configuration_object.database.connect_timeout_seconds = _read_integer_value(
		database_section,
		"connect_timeout_seconds",
		10,
	)

	configuration_object.sampling.rows_per_table = _read_integer_value(
		sampling_section,
		"rows_per_table",
		50,
	)
	configuration_object.sampling.statement_timeout_seconds = _read_integer_value(
		sampling_section,
		"statement_timeout_seconds",
		5,
	)
	configuration_object.sampling.maximum_cell_characters = _read_integer_value(
		sampling_section,
		"maximum_cell_characters",
		256,
	)
	configuration_object.sampling.skip_tables_above_rows = _read_integer_value(
		sampling_section,
		"skip_tables_above_rows",
		5000000,
	)

	configuration_object.filters.included_schemas = _extract_string_list(
		filters_section, "included_schemas"
	)
	configuration_object.filters.excluded_tables = _extract_string_list(
		filters_section, "excluded_tables"
	)
	configuration_object.filters.excluded_columns = _extract_string_list(
		filters_section, "excluded_columns"
	)

	raw_domain_map: object = filters_section.get("domain_prefix_map")
	if isinstance(raw_domain_map, dict):
		normalized_domain_map: dict[str, str] = {}
		for prefix_key, domain_value in raw_domain_map.items():
			normalized_domain_map[str(prefix_key)] = str(domain_value)
		configuration_object.filters.domain_prefix_map = normalized_domain_map

	output_directory_text: str = _read_string_value(
		output_section,
		"output_directory",
		"./reports",
	)
	configuration_object.output.output_directory = pathlib.Path(output_directory_text)
	configuration_object.output.write_json_report = _read_boolean_value(
		output_section,
		"write_json_report",
		True,
	)
	configuration_object.output.write_markdown_report = _read_boolean_value(
		output_section,
		"write_markdown_report",
		True,
	)
	configuration_object.output.write_csv_summary = _read_boolean_value(
		output_section,
		"write_csv_summary",
		False,
	)
	configuration_object.output.redact_samples = _read_boolean_value(
		output_section,
		"redact_samples",
		True,
	)
	configuration_object.rule_version = _read_string_value(
		parsed_document,
		"rule_version",
		"1.0.0",
	)

	return configuration_object


def _read_string_value(
	section: dict[str, object],
	key_name: str,
	default_value: str,
) -> str:
	"""
	@brief Reads a string value from a configuration section with type narrowing.
	@param section Configuration section mapping.
	@param key_name Key to read.
	@param default_value Fallback string when missing or non-string.
	@return String value.
	"""

	candidate_value: object = section.get(key_name)
	if isinstance(candidate_value, str):
		return candidate_value
	return default_value


def _read_integer_value(
	section: dict[str, object],
	key_name: str,
	default_value: int,
) -> int:
	"""
	@brief Reads an integer value safely without passing raw object to int().
	@param section Configuration section mapping.
	@param key_name Key to read.
	@param default_value Fallback integer when missing or invalid.
	@return Integer value.
	"""

	candidate_value: object = section.get(key_name)
	if isinstance(candidate_value, bool):
		return int(candidate_value)
	if isinstance(candidate_value, int):
		return candidate_value
	if isinstance(candidate_value, str):
		cleaned_text: str = candidate_value.strip()
		if cleaned_text.isdigit():
			return int(cleaned_text)
	return default_value


def _read_boolean_value(
	section: dict[str, object],
	key_name: str,
	default_value: bool,
) -> bool:
	"""
	@brief Reads a boolean value safely from a configuration section.
	@param section Configuration section mapping.
	@param key_name Key to read.
	@param default_value Fallback boolean when missing or non-bool.
	@return Boolean value.
	"""

	candidate_value: object = section.get(key_name)
	if isinstance(candidate_value, bool):
		return candidate_value
	return default_value


def _extract_section(
	document: dict[str, object],
	section_name: str,
) -> dict[str, object]:
	"""
	@brief Extracts a dictionary section safely from a parsed TOML document.
	@param document Root TOML mapping.
	@param section_name Section key to look up.
	@return Dictionary section or empty dictionary.
	"""

	section_mapping: dict[str, object] = {}
	candidate_value: object = document.get(section_name)
	if isinstance(candidate_value, dict):
		for key_name, item_value in candidate_value.items():
			section_mapping[str(key_name)] = item_value
	return section_mapping


def _extract_string_list(
	section: dict[str, object],
	key_name: str,
) -> list[str]:
	"""
	@brief Extracts a string list safely from a configuration section.
	@param section Configuration section mapping.
	@param key_name Target list key.
	@return List of strings.
	"""

	extracted_items: list[str] = []
	raw_value: object = section.get(key_name)
	if isinstance(raw_value, list):
		for entry in raw_value:
			extracted_items.append(str(entry))
	return extracted_items