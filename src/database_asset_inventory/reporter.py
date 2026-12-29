import csv
import dataclasses
import datetime
import json
import pathlib

from . import configuration
from . import lineage
from . import models


def build_report_payload(report: models.InventoryReport) -> dict[str, object]:
	"""
	@brief Converts an InventoryReport into a deterministic JSON-serializable dictionary.
	@param report Completed InventoryReport instance.
	@return Dictionary suitable for json.dumps.
	"""

	edges: list[lineage.LineageEdge] = lineage.build_lineage_edges(report.table_records)
	domain_groups: dict[str, list[str]] = lineage.group_tables_by_domain(report.table_records)

	table_payloads: list[dict[str, object]] = []
	for record in report.table_records:
		findings_by_column: dict[str, list[dict[str, object]]] = {}
		for column_name, findings in sorted(record.column_findings.items()):
			serialized_findings: list[dict[str, object]] = []
			for finding_item in findings:
				serialized_findings.append(
					{
						"rule_identifier": finding_item.rule_identifier,
						"category_name": finding_item.category_name,
						"severity": finding_item.severity.value,
						"source": finding_item.source.value,
						"masked_evidence": finding_item.masked_evidence,
						"confidence_score": finding_item.confidence_score,
					}
				)
			findings_by_column[column_name] = serialized_findings

		foreign_key_payloads: list[dict[str, str]] = [
			{
				"source_column": reference.source_column,
				"target_table": reference.target_table,
				"target_column": reference.target_column,
				"constraint_name": reference.constraint_name,
			}
			for reference in record.foreign_keys
		]

		table_payloads.append(
			{
				"schema_name": record.schema_name,
				"table_name": record.table_name,
				"business_domain": record.business_domain,
				"estimated_row_count": record.estimated_row_count,
				"sampled_row_count": record.sampled_row_count,
				"column_count": len(record.columns),
				"foreign_keys": foreign_key_payloads,
				"column_findings": findings_by_column,
			}
		)

	lineage_payloads: list[dict[str, str]] = [
		dataclasses.asdict(edge_item) for edge_item in edges
	]

	return {
		"database_backend": report.database_backend.value,
		"database_identifier": report.database_identifier,
		"schema_fingerprint": report.schema_fingerprint,
		"rule_version": report.rule_version,
		"generated_at_iso": report.generated_at_iso,
		"table_count": len(report.table_records),
		"domain_groups": domain_groups,
		"lineage_edges": lineage_payloads,
		"tables": table_payloads,
		"warnings": list(report.warnings),
	}


def render_markdown_report(report: models.InventoryReport) -> str:
	"""
	@brief Renders a human-readable Markdown inventory summary.
	@param report Completed InventoryReport instance.
	@return Markdown document string.
	"""

	lines: list[str] = []
	lines.append("# 数据库资产盘点报告")
	lines.append("")
	lines.append(f"- 后端引擎：`{report.database_backend.value}`")
	lines.append(f"- 目标标识：`{report.database_identifier}`")
	lines.append(f"- 结构指纹：`{report.schema_fingerprint}`")
	lines.append(f"- 规则版本：`{report.rule_version}`")
	lines.append(f"- 生成时间：`{report.generated_at_iso}`")
	lines.append(f"- 数据表总数：`{len(report.table_records)}`")
	lines.append("")
	lines.append("## 业务域分组")
	lines.append("")

	domain_groups: dict[str, list[str]] = lineage.group_tables_by_domain(report.table_records)
	for domain_name in sorted(domain_groups.keys()):
		table_names: list[str] = domain_groups[domain_name]
		joined_names: str = ", ".join(table_names)
		lines.append(f"- **{domain_name}** ({len(table_names)}): {joined_names}")
	lines.append("")

	lines.append("## 数据表风险摘要")
	lines.append("")
	lines.append("| 数据表 | 业务域 | 预估行数 | 抽样行数 | 命中列数 | 最高风险 |")
	lines.append("| --- | --- | --- | --- | --- | --- |")

	for record in report.table_records:
		hit_columns: int = 0
		highest_severity: models.RiskSeverity = models.RiskSeverity.INFORMATIONAL
		for findings in record.column_findings.values():
			if findings:
				hit_columns += 1
			for finding_item in findings:
				if _severity_rank(finding_item.severity) > _severity_rank(highest_severity):
					highest_severity = finding_item.severity
		lines.append(
			f"| `{record.table_name}` | {record.business_domain} | "
			f"{record.estimated_row_count} | {record.sampled_row_count} | "
			f"{hit_columns} | {highest_severity.value} |"
		)

	lines.append("")
	edges: list[lineage.LineageEdge] = lineage.build_lineage_edges(report.table_records)
	lines.append("## 外键血缘关系")
	lines.append("")
	if edges:
		for edge_item in edges:
			lines.append(
				f"- `{edge_item.source_table}.{edge_item.source_column}` -> "
				f"`{edge_item.target_table}.{edge_item.target_column}`"
			)
	else:
		lines.append("- 无外键关联")

	if report.warnings:
		lines.append("")
		lines.append("## 告警")
		lines.append("")
		for warning_text in report.warnings:
			lines.append(f"- {warning_text}")

	lines.append("")
	return "\n".join(lines)


def write_inventory_reports(
	report: models.InventoryReport,
	output_settings: configuration.OutputSettings,
) -> list[pathlib.Path]:
	"""
	@brief Writes configured report artifacts into output_directory.
	@param report Completed InventoryReport instance.
	@param output_settings Output format and path settings.
	@return List of written file paths.
	"""

	written_paths: list[pathlib.Path] = []
	output_directory: pathlib.Path = output_settings.output_directory
	output_directory.mkdir(parents=True, exist_ok=True)

	timestamp_slug: str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

	if output_settings.write_json_report:
		json_path: pathlib.Path = output_directory / f"inventory_report_{timestamp_slug}.json"
		payload: dict[str, object] = build_report_payload(report)
		json_text: str = json.dumps(payload, ensure_ascii=False, indent=2)
		json_path.write_text(json_text, encoding="utf-8")
		written_paths.append(json_path)

	if output_settings.write_markdown_report:
		markdown_path: pathlib.Path = output_directory / f"inventory_report_{timestamp_slug}.md"
		markdown_text: str = render_markdown_report(report)
		markdown_path.write_text(markdown_text, encoding="utf-8")
		written_paths.append(markdown_path)

	if output_settings.write_csv_summary:
		csv_path: pathlib.Path = output_directory / f"inventory_summary_{timestamp_slug}.csv"
		_write_csv_summary_file(csv_path, report)
		written_paths.append(csv_path)

	return written_paths


def _write_csv_summary_file(
	csv_path: pathlib.Path,
	report: models.InventoryReport,
) -> None:
	"""
	@brief Writes a flat CSV summary of column-level findings.
	@param csv_path Destination CSV file path.
	@param report Completed InventoryReport instance.
	"""

	with csv_path.open("w", encoding="utf-8", newline="") as csv_file:
		csv_writer = csv.writer(csv_file)
		csv_writer.writerow(
			[
				"table_name",
				"business_domain",
				"column_name",
				"rule_identifier",
				"category_name",
				"severity",
				"source",
				"masked_evidence",
				"confidence_score",
			]
		)
		for record in report.table_records:
			for column_name in sorted(record.column_findings.keys()):
				for finding_item in record.column_findings[column_name]:
					csv_writer.writerow(
						[
							record.table_name,
							record.business_domain,
							column_name,
							finding_item.rule_identifier,
							finding_item.category_name,
							finding_item.severity.value,
							finding_item.source.value,
							finding_item.masked_evidence,
							finding_item.confidence_score,
						]
					)


def _severity_rank(severity: models.RiskSeverity) -> int:
	"""
	@brief Maps RiskSeverity to an integer rank for comparison.
	@param severity Severity enum value.
	@return Numeric rank.
	"""

	if severity == models.RiskSeverity.HIGH:
		return 3
	if severity == models.RiskSeverity.MEDIUM:
		return 2
	if severity == models.RiskSeverity.LOW:
		return 1
	return 0