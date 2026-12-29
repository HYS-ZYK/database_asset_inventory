import argparse
import datetime
import pathlib
import sys

from . import configuration
from . import connector
from . import lineage
from . import models
from . import reporter
from . import sampler
from .detectors import base_detector
from .detectors import column_name_rules
from .detectors import sample_value_rules


def build_argument_parser() -> argparse.ArgumentParser:
	"""
	@brief Constructs the CLI argument parser for database asset inventory.
	@return Configured ArgumentParser instance.
	"""

	parser: argparse.ArgumentParser = argparse.ArgumentParser(
		prog="database-asset-inventory",
		description="Scan relational database assets and emit sensitivity reports.",
	)
	subparsers: argparse._SubParsersAction[argparse.ArgumentParser] = parser.add_subparsers(
		dest="subcommand",
		required=True,
	)

	scan_parser: argparse.ArgumentParser = subparsers.add_parser(
		"scan",
		help="Run metadata discovery, bounded sampling, and rule detection.",
	)
	scan_parser.add_argument(
		"--configuration",
		type=pathlib.Path,
		default=pathlib.Path("./configuration.toml"),
		help="Path to configuration.toml file.",
	)

	return parser


def run_scan_workflow(configuration_path: pathlib.Path) -> list[pathlib.Path]:
	"""
	@brief Executes a full scan pipeline and writes configured reports.
	@param configuration_path Path to configuration.toml.
	@return Paths of generated report files.
	"""

	application_configuration: configuration.ApplicationConfiguration = (
		configuration.load_configuration_from_file(configuration_path)
	)
	database_connector: connector.DatabaseConnector = connector.create_connector(
		application_configuration.database
	)

	excluded_tables_set: set[str] = {
		name.strip().lower()
		for name in application_configuration.filters.excluded_tables
		if name.strip()
	}

	effective_schema_name: str = (
		"main"
		if application_configuration.database.backend == models.DatabaseBackend.SQLITE
		else application_configuration.database.schema_name
	)

	detectors: list[base_detector.BaseDetector] = [
		column_name_rules.ColumnNameDetector(),
		sample_value_rules.SampleValueDetector(),
	]

	table_records: list[models.TableAssetRecord] = []
	warnings: list[str] = []

	database_connector.connect()
	try:
		raw_table_names: list[str] = database_connector.list_table_names()
		active_table_names: list[str] = [
			table_name
			for table_name in raw_table_names
			if table_name.strip().lower() not in excluded_tables_set
		]
		schema_fingerprint: str = database_connector.compute_schema_fingerprint(
			active_table_names
		)

		for table_name in active_table_names:
			columns: list[models.ColumnMetadata] = database_connector.fetch_column_metadata(
				table_name
			)
			foreign_keys: list[models.ForeignKeyReference] = (
				database_connector.fetch_foreign_keys(table_name)
			)
			business_domain: str = lineage.classify_business_domain(
				table_name,
				application_configuration.filters.domain_prefix_map,
			)

			sampling_outcome: sampler.SamplingOutcome = sampler.collect_table_samples(
				database_connector=database_connector,
				table_name=table_name,
				columns=columns,
				sampling_settings=application_configuration.sampling,
				filter_settings=application_configuration.filters,
				redact_enabled=application_configuration.output.redact_samples,
			)
			if sampling_outcome.warning_message:
				warnings.append(sampling_outcome.warning_message)

			column_findings: dict[str, list[models.SensitivityFinding]] = {}
			for column_item in columns:
				sample_values: list[str] = sampling_outcome.raw_column_samples.get(
					column_item.column_name,
					[],
				)
				aggregated_findings: list[models.SensitivityFinding] = []
				for detector_instance in detectors:
					matched_findings: list[models.SensitivityFinding] = (
						detector_instance.evaluate_column(column_item, sample_values)
					)
					aggregated_findings = base_detector.merge_findings(
						aggregated_findings,
						matched_findings,
					)
				if aggregated_findings:
					column_findings[column_item.column_name] = aggregated_findings

			record_item: models.TableAssetRecord = models.TableAssetRecord(
				schema_name=effective_schema_name,
				table_name=table_name,
				business_domain=business_domain,
				estimated_row_count=sampling_outcome.estimated_row_count,
				sampled_row_count=sampling_outcome.sampled_row_count,
				columns=columns,
				foreign_keys=foreign_keys,
				column_findings=column_findings,
			)
			table_records.append(record_item)
	except Exception:
		schema_fingerprint = ""
		raise
	finally:
		database_connector.close()

	database_identifier: str = (
		str(application_configuration.database.sqlite_path)
		if application_configuration.database.backend == models.DatabaseBackend.SQLITE
		else (
			f"{application_configuration.database.host_name}:"
			f"{application_configuration.database.port_number}/"
			f"{application_configuration.database.database_name}"
		)
	)

	report_object: models.InventoryReport = models.InventoryReport(
		database_backend=application_configuration.database.backend,
		database_identifier=database_identifier,
		schema_fingerprint=schema_fingerprint,
		rule_version=application_configuration.rule_version,
		generated_at_iso=datetime.datetime.now(datetime.timezone.utc).isoformat(),
		table_records=table_records,
		warnings=warnings,
	)

	return reporter.write_inventory_reports(
		report_object,
		application_configuration.output,
	)


def main_entry_point(arguments: list[str] | None = None) -> int:
	"""
	@brief Main CLI entry point returning a POSIX-style exit code.
	@param arguments Optional CLI argument list for testing.
	@return Exit status integer.
	"""

	parser: argparse.ArgumentParser = build_argument_parser()
	parsed_arguments: argparse.Namespace = parser.parse_args(arguments)

	if parsed_arguments.subcommand == "scan":
		configuration_path: pathlib.Path = parsed_arguments.configuration
		written_files: list[pathlib.Path] = run_scan_workflow(configuration_path)
		for file_path in written_files:
			print(str(file_path))
		return 0

	return 1


if __name__ == "__main__":
	sys.exit(main_entry_point())