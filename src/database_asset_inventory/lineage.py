import dataclasses

from . import models


@dataclasses.dataclass
class LineageEdge:
	"""
	@brief Directed table-to-table foreign key edge for lineage reporting.
	"""

	source_table: str = ""
	source_column: str = ""
	target_table: str = ""
	target_column: str = ""
	constraint_name: str = ""


def classify_business_domain(
	table_name: str,
	domain_prefix_map: dict[str, str],
) -> str:
	"""
	@brief Infers the business domain of a table from configured name prefixes.
	@param table_name Target table name.
	@param domain_prefix_map Mapping from prefix string to domain label.
	@return Matched domain name, or 'unknown' when no prefix matches.
	"""

	normalized_table_name: str = table_name.strip().lower()
	sorted_prefixes: list[tuple[str, str]] = sorted(
		domain_prefix_map.items(),
		key=lambda pair: len(pair[0]),
		reverse=True,
	)
	for prefix_key, domain_label in sorted_prefixes:
		normalized_prefix: str = prefix_key.strip().lower()
		if normalized_prefix and normalized_table_name.startswith(normalized_prefix):
			return domain_label
	return "unknown"


def build_lineage_edges(
	table_records: list[models.TableAssetRecord],
) -> list[LineageEdge]:
	"""
	@brief Collects and sorts foreign key edges across all scanned tables.
	@param table_records Inventory records containing foreign key lists.
	@return Deterministically ordered list of LineageEdge items.
	"""

	edges: list[LineageEdge] = []
	for record in table_records:
		for reference in record.foreign_keys:
			edge_item: LineageEdge = LineageEdge(
				source_table=record.table_name,
				source_column=reference.source_column,
				target_table=reference.target_table,
				target_column=reference.target_column,
				constraint_name=reference.constraint_name,
			)
			edges.append(edge_item)
	edges.sort(
		key=lambda edge: (
			edge.source_table,
			edge.source_column,
			edge.target_table,
			edge.target_column,
		)
	)
	return edges


def group_tables_by_domain(
	table_records: list[models.TableAssetRecord],
) -> dict[str, list[str]]:
	"""
	@brief Groups table names by their assigned business domain.
	@param table_records Scanned table asset records.
	@return Mapping from domain label to sorted list of table names.
	"""

	grouped_domains: dict[str, list[str]] = {}
	for record in table_records:
		domain_key: str = record.business_domain or "unknown"
		if domain_key not in grouped_domains:
			grouped_domains[domain_key] = []
		grouped_domains[domain_key].append(record.table_name)
	for domain_key in grouped_domains:
		grouped_domains[domain_key].sort()
	return grouped_domains