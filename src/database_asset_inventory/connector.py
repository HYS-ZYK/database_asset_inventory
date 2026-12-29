import abc
import hashlib
import importlib
import sqlite3
import types

from . import configuration
from . import models


class DatabaseConnector(abc.ABC):
	"""
	@brief Abstract interface for metadata discovery and bounded row sampling.
	"""

	@abc.abstractmethod
	def connect(self) -> None:
		"""
		@brief Opens the underlying database connection.
		"""

	@abc.abstractmethod
	def close(self) -> None:
		"""
		@brief Closes the underlying database connection safely.
		"""

	@abc.abstractmethod
	def list_table_names(self) -> list[str]:
		"""
		@brief Lists candidate table names in the configured schema or database.
		@return Sorted list of table names.
		"""

	@abc.abstractmethod
	def fetch_column_metadata(self, table_name: str) -> list[models.ColumnMetadata]:
		"""
		@brief Retrieves column metadata for a single table.
		@param table_name Target table name.
		@return Ordered list of ColumnMetadata entries.
		"""

	@abc.abstractmethod
	def fetch_foreign_keys(self, table_name: str) -> list[models.ForeignKeyReference]:
		"""
		@brief Retrieves outgoing foreign key references for a single table.
		@param table_name Target table name.
		@return List of ForeignKeyReference records.
		"""

	@abc.abstractmethod
	def estimate_row_count(self, table_name: str) -> int:
		"""
		@brief Estimates or counts rows for a single table.
		@param table_name Target table name.
		@return Non-negative row count estimate.
		"""

	@abc.abstractmethod
	def fetch_sample_rows(
		self,
		table_name: str,
		column_names: list[str],
		maximum_rows: int,
		maximum_cell_characters: int,
	) -> list[dict[str, str]]:
		"""
		@brief Fetches up to maximum_rows rows with truncated stringified values.
		@param table_name Target table name.
		@param column_names Columns to project in the sample query.
		@param maximum_rows Upper limit on returned sample rows.
		@param maximum_cell_characters Maximum character length per cell value.
		@return List of dictionaries mapping column name to truncated text value.
		"""

	def compute_schema_fingerprint(self, table_names: list[str]) -> str:
		"""
		@brief Computes a deterministic SHA-256 fingerprint over table and column metadata.
		@param table_names Table names included in the fingerprint calculation.
		@return Hexadecimal SHA-256 digest string.
		"""

		hasher: hashlib._Hash = hashlib.sha256()
		sorted_names: list[str] = sorted(table_names)
		for current_table in sorted_names:
			hasher.update(f"table:{current_table}\n".encode("utf-8"))
			columns: list[models.ColumnMetadata] = self.fetch_column_metadata(current_table)
			for column_item in columns:
				signature: str = (
					f"{column_item.ordinal_position}:{column_item.column_name}:"
					f"{column_item.data_type}:{column_item.is_nullable}:{column_item.column_key}\n"
				)
				hasher.update(signature.encode("utf-8"))
			foreign_keys: list[models.ForeignKeyReference] = self.fetch_foreign_keys(current_table)
			for reference_item in foreign_keys:
				reference_signature: str = (
					f"fk:{reference_item.source_column}->{reference_item.target_table}."
					f"{reference_item.target_column}\n"
				)
				hasher.update(reference_signature.encode("utf-8"))
		return hasher.hexdigest()


class SqliteConnector(DatabaseConnector):
	"""
	@brief SQLite implementation using Python standard library sqlite3.
	"""

	def __init__(self, connection_settings: configuration.DatabaseConnectionSettings) -> None:
		"""
		@brief Initializes SQLite connector state.
		@param connection_settings Database connection configuration.
		"""

		self._settings: configuration.DatabaseConnectionSettings = connection_settings
		self._connection: sqlite3.Connection | None = None

	def connect(self) -> None:
		"""
		@brief Opens the SQLite database file and enables foreign key inspection.
		"""

		database_path: str = str(self._settings.sqlite_path)
		timeout_seconds: float = float(self._settings.connect_timeout_seconds)
		connection_handle: sqlite3.Connection = sqlite3.connect(
			database_path,
			timeout=timeout_seconds,
		)
		connection_handle.execute("PRAGMA foreign_keys = ON;")
		self._connection = connection_handle

	def close(self) -> None:
		"""
		@brief Closes the SQLite connection if open.
		"""

		if self._connection is not None:
			self._connection.close()
			self._connection = None

	def _require_connection(self) -> sqlite3.Connection:
		"""
		@brief Returns active connection or raises RuntimeError.
		@return Active sqlite3.Connection instance.
		"""

		if self._connection is None:
			raise RuntimeError("SQLite connection has not been opened.")
		return self._connection

	def list_table_names(self) -> list[str]:
		"""
		@brief Lists non-internal SQLite tables.
		@return Sorted list of table names.
		"""

		connection_handle: sqlite3.Connection = self._require_connection()
		query_sql: str = (
			"SELECT name FROM sqlite_master "
			"WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
			"ORDER BY name;"
		)
		cursor: sqlite3.Cursor = connection_handle.execute(query_sql)
		rows: list[tuple[object, ...]] = cursor.fetchall()
		table_names: list[str] = []
		for row_item in rows:
			if row_item and row_item[0] is not None:
				table_names.append(str(row_item[0]))
		return table_names

	def fetch_column_metadata(self, table_name: str) -> list[models.ColumnMetadata]:
		"""
		@brief Reads column metadata via PRAGMA table_info.
		@param table_name Target SQLite table name.
		@return Ordered list of ColumnMetadata entries.
		"""

		connection_handle: sqlite3.Connection = self._require_connection()
		quoted_table: str = _quote_ansi_identifier(table_name)
		cursor: sqlite3.Cursor = connection_handle.execute(f"PRAGMA table_info({quoted_table});")
		rows: list[tuple[object, ...]] = cursor.fetchall()
		columns: list[models.ColumnMetadata] = []
		for row_item in rows:
			ordinal: int = _coerce_integer(row_item[0], 0)
			column_name: str = _coerce_string(row_item[1], "")
			data_type: str = _coerce_string(row_item[2], "")
			not_null_flag: int = _coerce_integer(row_item[3], 0)
			primary_key_flag: int = _coerce_integer(row_item[5], 0)
			column_key: str = "PRI" if primary_key_flag > 0 else ""
			column_entry: models.ColumnMetadata = models.ColumnMetadata(
				table_name=table_name,
				column_name=column_name,
				data_type=data_type,
				is_nullable=(not_null_flag == 0),
				column_key=column_key,
				column_comment="",
				ordinal_position=ordinal,
			)
			columns.append(column_entry)
		return columns

	def fetch_foreign_keys(self, table_name: str) -> list[models.ForeignKeyReference]:
		"""
		@brief Reads outgoing foreign keys via PRAGMA foreign_key_list.
		@param table_name Target SQLite table name.
		@return List of ForeignKeyReference records.
		"""

		connection_handle: sqlite3.Connection = self._require_connection()
		quoted_table: str = _quote_ansi_identifier(table_name)
		cursor: sqlite3.Cursor = connection_handle.execute(
			f"PRAGMA foreign_key_list({quoted_table});"
		)
		rows: list[tuple[object, ...]] = cursor.fetchall()
		references: list[models.ForeignKeyReference] = []
		for row_item in rows:
			reference_id: int = _coerce_integer(row_item[0], 0)
			target_table: str = _coerce_string(row_item[2], "")
			source_column: str = _coerce_string(row_item[3], "")
			target_column: str = _coerce_string(row_item[4], "")
			reference_entry: models.ForeignKeyReference = models.ForeignKeyReference(
				source_column=source_column,
				target_table=target_table,
				target_column=target_column,
				constraint_name=f"fk_sqlite_{table_name}_{reference_id}",
			)
			references.append(reference_entry)
		return references

	def estimate_row_count(self, table_name: str) -> int:
		"""
		@brief Counts rows in a SQLite table using COUNT(*).
		@param table_name Target SQLite table name.
		@return Exact row count.
		"""

		connection_handle: sqlite3.Connection = self._require_connection()
		quoted_table: str = _quote_ansi_identifier(table_name)
		cursor: sqlite3.Cursor = connection_handle.execute(
			f"SELECT COUNT(*) FROM {quoted_table};"
		)
		single_row: tuple[object, ...] | None = cursor.fetchone()
		row_total: int = 0
		if single_row is not None and single_row[0] is not None:
			row_total = _coerce_integer(single_row[0], 0)
		return row_total

	def fetch_sample_rows(
		self,
		table_name: str,
		column_names: list[str],
		maximum_rows: int,
		maximum_cell_characters: int,
	) -> list[dict[str, str]]:
		"""
		@brief Selects a bounded sample of rows from a SQLite table.
		@param table_name Target SQLite table name.
		@param column_names Columns to fetch.
		@param maximum_rows Maximum rows to return.
		@param maximum_cell_characters Truncation threshold per cell.
		@return List of sampled rows mapped by column name.
		"""

		sampled_rows: list[dict[str, str]] = []
		if not column_names or maximum_rows <= 0:
			return sampled_rows
		connection_handle: sqlite3.Connection = self._require_connection()
		quoted_columns: list[str] = [_quote_ansi_identifier(name) for name in column_names]
		projection_sql: str = ", ".join(quoted_columns)
		quoted_table: str = _quote_ansi_identifier(table_name)
		query_sql: str = f"SELECT {projection_sql} FROM {quoted_table} LIMIT ?;"
		cursor: sqlite3.Cursor = connection_handle.execute(query_sql, (maximum_rows,))
		raw_rows: list[tuple[object, ...]] = cursor.fetchall()
		for raw_row in raw_rows:
			row_dictionary: dict[str, str] = {}
			for index_position, column_name in enumerate(column_names):
				raw_value: object = raw_row[index_position]
				row_dictionary[column_name] = _stringify_and_truncate(
					raw_value,
					maximum_cell_characters,
				)
			sampled_rows.append(row_dictionary)
		return sampled_rows


class PostgresqlConnector(DatabaseConnector):
	"""
	@brief PostgreSQL implementation backed by optional psycopg driver.
	"""

	def __init__(self, connection_settings: configuration.DatabaseConnectionSettings) -> None:
		"""
		@brief Initializes PostgreSQL connector state.
		@param connection_settings Database connection configuration.
		"""

		self._settings: configuration.DatabaseConnectionSettings = connection_settings
		self._connection: object = None

	def connect(self) -> None:
		"""
		@brief Connects to PostgreSQL using psycopg.
		"""

		driver_module: types.ModuleType = importlib.import_module("psycopg")
		connect_callable: object = getattr(driver_module, "connect")
		if not callable(connect_callable):
			raise RuntimeError("psycopg.connect is not callable.")
		connection_handle: object = connect_callable(
			host=self._settings.host_name,
			port=self._settings.port_number,
			dbname=self._settings.database_name,
			user=self._settings.user_name,
			password=self._settings.password_value,
			connect_timeout=self._settings.connect_timeout_seconds,
		)
		self._connection = connection_handle

	def close(self) -> None:
		"""
		@brief Closes the PostgreSQL connection if open.
		"""

		if self._connection is not None:
			close_callable: object = getattr(self._connection, "close")
			if callable(close_callable):
				close_callable()
			self._connection = None

	def _require_connection(self) -> object:
		"""
		@brief Returns active connection or raises RuntimeError.
		@return Active psycopg connection handle.
		"""

		if self._connection is None:
			raise RuntimeError("PostgreSQL connection has not been opened.")
		return self._connection

	def list_table_names(self) -> list[str]:
		"""
		@brief Lists base tables in the configured PostgreSQL schema.
		@return Sorted list of table names.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT table_name FROM information_schema.tables "
			"WHERE table_schema = %s AND table_type = 'BASE TABLE' "
			"ORDER BY table_name;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.schema_name,),
		)
		table_names: list[str] = [
			_coerce_string(row_item[0], "")
			for row_item in rows
			if row_item and row_item[0] is not None
		]
		return table_names

	def fetch_column_metadata(self, table_name: str) -> list[models.ColumnMetadata]:
		"""
		@brief Fetches column metadata from information_schema.columns.
		@param table_name Target table name.
		@return Ordered list of ColumnMetadata entries.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT column_name, data_type, is_nullable, ordinal_position "
			"FROM information_schema.columns "
			"WHERE table_schema = %s AND table_name = %s "
			"ORDER BY ordinal_position;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.schema_name, table_name),
		)
		columns: list[models.ColumnMetadata] = []
		for row_item in rows:
			column_entry: models.ColumnMetadata = models.ColumnMetadata(
				table_name=table_name,
				column_name=_coerce_string(row_item[0], ""),
				data_type=_coerce_string(row_item[1], ""),
				is_nullable=(_coerce_string(row_item[2], "").upper() == "YES"),
				column_key="",
				column_comment="",
				ordinal_position=_coerce_integer(row_item[3], 0),
			)
			columns.append(column_entry)
		return columns

	def fetch_foreign_keys(self, table_name: str) -> list[models.ForeignKeyReference]:
		"""
		@brief Fetches outgoing foreign keys from PostgreSQL catalog views.
		@param table_name Target table name.
		@return List of ForeignKeyReference records.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT kcu.column_name, ccu.table_name, ccu.column_name, tc.constraint_name "
			"FROM information_schema.table_constraints AS tc "
			"JOIN information_schema.key_column_usage AS kcu "
			"  ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema "
			"JOIN information_schema.constraint_column_usage AS ccu "
			"  ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema "
			"WHERE tc.constraint_type = 'FOREIGN KEY' "
			"  AND tc.table_schema = %s AND tc.table_name = %s;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.schema_name, table_name),
		)
		references: list[models.ForeignKeyReference] = []
		for row_item in rows:
			reference_entry: models.ForeignKeyReference = models.ForeignKeyReference(
				source_column=_coerce_string(row_item[0], ""),
				target_table=_coerce_string(row_item[1], ""),
				target_column=_coerce_string(row_item[2], ""),
				constraint_name=_coerce_string(row_item[3], ""),
			)
			references.append(reference_entry)
		return references

	def estimate_row_count(self, table_name: str) -> int:
		"""
		@brief Estimates row count using pg_class.reltuples with fallback.
		@param table_name Target table name.
		@return Estimated row count.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT COALESCE(c.reltuples::bigint, 0) "
			"FROM pg_class AS c "
			"JOIN pg_namespace AS n ON n.oid = c.relnamespace "
			"WHERE n.nspname = %s AND c.relname = %s;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.schema_name, table_name),
		)
		estimate: int = 0
		if rows and rows[0][0] is not None:
			estimate = max(0, _coerce_integer(rows[0][0], 0))
		return estimate

	def fetch_sample_rows(
		self,
		table_name: str,
		column_names: list[str],
		maximum_rows: int,
		maximum_cell_characters: int,
	) -> list[dict[str, str]]:
		"""
		@brief Fetches bounded sample rows from a PostgreSQL table.
		@param table_name Target table name.
		@param column_names Columns to project.
		@param maximum_rows Maximum rows to return.
		@param maximum_cell_characters Truncation threshold per cell.
		@return List of sampled rows mapped by column name.
		"""

		sampled_rows: list[dict[str, str]] = []
		if not column_names or maximum_rows <= 0:
			return sampled_rows
		connection_handle: object = self._require_connection()
		quoted_schema: str = _quote_ansi_identifier(self._settings.schema_name)
		quoted_table: str = _quote_ansi_identifier(table_name)
		projection_sql: str = ", ".join(_quote_ansi_identifier(name) for name in column_names)
		query_sql: str = (
			f"SELECT {projection_sql} FROM {quoted_schema}.{quoted_table} LIMIT %s;"
		)
		raw_rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(maximum_rows,),
		)
		for raw_row in raw_rows:
			row_dictionary: dict[str, str] = {}
			for index_position, column_name in enumerate(column_names):
				row_dictionary[column_name] = _stringify_and_truncate(
					raw_row[index_position],
					maximum_cell_characters,
				)
			sampled_rows.append(row_dictionary)
		return sampled_rows


class MysqlConnector(DatabaseConnector):
	"""
	@brief MySQL implementation backed by optional pymysql driver.
	"""

	def __init__(self, connection_settings: configuration.DatabaseConnectionSettings) -> None:
		"""
		@brief Initializes MySQL connector state.
		@param connection_settings Database connection configuration.
		"""

		self._settings: configuration.DatabaseConnectionSettings = connection_settings
		self._connection: object = None

	def connect(self) -> None:
		"""
		@brief Connects to MySQL using pymysql.
		"""

		driver_module: types.ModuleType = importlib.import_module("pymysql")
		connect_callable: object = getattr(driver_module, "connect")
		if not callable(connect_callable):
			raise RuntimeError("pymysql.connect is not callable.")
		connection_handle: object = connect_callable(
			host=self._settings.host_name,
			port=self._settings.port_number,
			database=self._settings.database_name,
			user=self._settings.user_name,
			password=self._settings.password_value,
			connect_timeout=self._settings.connect_timeout_seconds,
			charset="utf8mb4",
		)
		self._connection = connection_handle

	def close(self) -> None:
		"""
		@brief Closes the MySQL connection if open.
		"""

		if self._connection is not None:
			close_callable: object = getattr(self._connection, "close")
			if callable(close_callable):
				close_callable()
			self._connection = None

	def _require_connection(self) -> object:
		"""
		@brief Returns active connection or raises RuntimeError.
		@return Active pymysql connection handle.
		"""

		if self._connection is None:
			raise RuntimeError("MySQL connection has not been opened.")
		return self._connection

	def list_table_names(self) -> list[str]:
		"""
		@brief Lists base tables in the configured MySQL database.
		@return Sorted list of table names.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT table_name FROM information_schema.tables "
			"WHERE table_schema = %s AND table_type = 'BASE TABLE' "
			"ORDER BY table_name;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.database_name,),
		)
		return [
			_coerce_string(row_item[0], "")
			for row_item in rows
			if row_item and row_item[0] is not None
		]

	def fetch_column_metadata(self, table_name: str) -> list[models.ColumnMetadata]:
		"""
		@brief Fetches column metadata from information_schema.columns.
		@param table_name Target table name.
		@return Ordered list of ColumnMetadata entries.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT column_name, data_type, is_nullable, column_key, column_comment, ordinal_position "
			"FROM information_schema.columns "
			"WHERE table_schema = %s AND table_name = %s "
			"ORDER BY ordinal_position;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.database_name, table_name),
		)
		columns: list[models.ColumnMetadata] = []
		for row_item in rows:
			column_entry: models.ColumnMetadata = models.ColumnMetadata(
				table_name=table_name,
				column_name=_coerce_string(row_item[0], ""),
				data_type=_coerce_string(row_item[1], ""),
				is_nullable=(_coerce_string(row_item[2], "").upper() == "YES"),
				column_key=_coerce_string(row_item[3], ""),
				column_comment=_coerce_string(row_item[4], ""),
				ordinal_position=_coerce_integer(row_item[5], 0),
			)
			columns.append(column_entry)
		return columns

	def fetch_foreign_keys(self, table_name: str) -> list[models.ForeignKeyReference]:
		"""
		@brief Fetches outgoing foreign keys from information_schema.key_column_usage.
		@param table_name Target table name.
		@return List of ForeignKeyReference records.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT column_name, referenced_table_name, referenced_column_name, constraint_name "
			"FROM information_schema.key_column_usage "
			"WHERE table_schema = %s AND table_name = %s "
			"  AND referenced_table_name IS NOT NULL;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.database_name, table_name),
		)
		references: list[models.ForeignKeyReference] = []
		for row_item in rows:
			reference_entry: models.ForeignKeyReference = models.ForeignKeyReference(
				source_column=_coerce_string(row_item[0], ""),
				target_table=_coerce_string(row_item[1], ""),
				target_column=_coerce_string(row_item[2], ""),
				constraint_name=_coerce_string(row_item[3], ""),
			)
			references.append(reference_entry)
		return references

	def estimate_row_count(self, table_name: str) -> int:
		"""
		@brief Estimates row count from information_schema.tables.table_rows.
		@param table_name Target table name.
		@return Estimated row count.
		"""

		connection_handle: object = self._require_connection()
		query_sql: str = (
			"SELECT COALESCE(table_rows, 0) FROM information_schema.tables "
			"WHERE table_schema = %s AND table_name = %s;"
		)
		rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(self._settings.database_name, table_name),
		)
		estimate: int = 0
		if rows and rows[0][0] is not None:
			estimate = max(0, _coerce_integer(rows[0][0], 0))
		return estimate

	def fetch_sample_rows(
		self,
		table_name: str,
		column_names: list[str],
		maximum_rows: int,
		maximum_cell_characters: int,
	) -> list[dict[str, str]]:
		"""
		@brief Fetches bounded sample rows from a MySQL table.
		@param table_name Target table name.
		@param column_names Columns to project.
		@param maximum_rows Maximum rows to return.
		@param maximum_cell_characters Truncation threshold per cell.
		@return List of sampled rows mapped by column name.
		"""

		sampled_rows: list[dict[str, str]] = []
		if not column_names or maximum_rows <= 0:
			return sampled_rows
		connection_handle: object = self._require_connection()
		quoted_database: str = _quote_backtick_identifier(self._settings.database_name)
		quoted_table: str = _quote_backtick_identifier(table_name)
		projection_sql: str = ", ".join(
			_quote_backtick_identifier(name) for name in column_names
		)
		query_sql: str = (
			f"SELECT {projection_sql} FROM {quoted_database}.{quoted_table} LIMIT %s;"
		)
		raw_rows: list[tuple[object, ...]] = _execute_fetchall(
			connection_handle,
			query_sql,
			(maximum_rows,),
		)
		for raw_row in raw_rows:
			row_dictionary: dict[str, str] = {}
			for index_position, column_name in enumerate(column_names):
				row_dictionary[column_name] = _stringify_and_truncate(
					raw_row[index_position],
					maximum_cell_characters,
				)
			sampled_rows.append(row_dictionary)
		return sampled_rows


def create_connector(
	connection_settings: configuration.DatabaseConnectionSettings,
) -> DatabaseConnector:
	"""
	@brief Factory function returning a connector matching the configured backend.
	@param connection_settings Database connection settings.
	@return Concrete DatabaseConnector instance.
	@throws ValueError If the configured backend is unsupported.
	"""

	if connection_settings.backend == models.DatabaseBackend.SQLITE:
		return SqliteConnector(connection_settings)
	if connection_settings.backend == models.DatabaseBackend.POSTGRESQL:
		return PostgresqlConnector(connection_settings)
	if connection_settings.backend == models.DatabaseBackend.MYSQL:
		return MysqlConnector(connection_settings)
	raise ValueError(f"Unsupported backend: {connection_settings.backend}")


def _quote_ansi_identifier(identifier: str) -> str:
	"""
	@brief Quotes a SQL identifier using ANSI double quotes.
	@param identifier Unquoted identifier string.
	@return Escaped quoted identifier.
	"""

	escaped: str = identifier.replace('"', '""')
	return f'"{escaped}"'


def _quote_backtick_identifier(identifier: str) -> str:
	"""
	@brief Quotes a MySQL identifier using backticks.
	@param identifier Unquoted identifier string.
	@return Escaped quoted identifier.
	"""

	escaped: str = identifier.replace("`", "``")
	return f"`{escaped}`"


def _coerce_string(raw_value: object, default_value: str) -> str:
	"""
	@brief Safely converts a database value to a string without PyCharm object warnings.
	@param raw_value Raw value from cursor.
	@param default_value Fallback string when None.
	@return String representation.
	"""

	if raw_value is None:
		return default_value
	if isinstance(raw_value, bytes):
		return raw_value.decode("utf-8", errors="replace")
	return str(raw_value)


def _coerce_integer(raw_value: object, default_value: int) -> int:
	"""
	@brief Safely converts a database value to int without overload mismatches.
	@param raw_value Raw value from cursor.
	@param default_value Fallback integer on failure.
	@return Integer value.
	"""

	if isinstance(raw_value, bool):
		return int(raw_value)
	if isinstance(raw_value, int):
		return raw_value
	if isinstance(raw_value, float):
		return int(raw_value)
	if isinstance(raw_value, str):
		cleaned_text: str = raw_value.strip()
		if cleaned_text.lstrip("-").isdigit():
			return int(cleaned_text)
	return default_value


def _stringify_and_truncate(raw_value: object, maximum_characters: int) -> str:
	"""
	@brief Converts a cell value to string and truncates to maximum_characters.
	@param raw_value Value returned by database cursor.
	@param maximum_characters Maximum retained character length.
	@return Truncated string representation.
	"""

	text_value: str = _coerce_string(raw_value, "")
	if maximum_characters > 0 and len(text_value) > maximum_characters:
		text_value = text_value[:maximum_characters]
	return text_value


def _execute_fetchall(
	connection_handle: object,
	query_sql: str,
	parameters: tuple[object, ...],
) -> list[tuple[object, ...]]:
	"""
	@brief Executes a parameterized query on a DB-API connection and closes cursor.
	@param connection_handle Active DB-API connection.
	@param query_sql Parameterized SQL statement.
	@param parameters Query bind parameters.
	@return Fetched rows list.
	"""

	cursor_factory: object = getattr(connection_handle, "cursor")
	if not callable(cursor_factory):
		raise RuntimeError("Database connection does not expose a callable cursor method.")
	cursor_handle: object = cursor_factory()
	try:
		execute_callable: object = getattr(cursor_handle, "execute")
		if not callable(execute_callable):
			raise RuntimeError("Database cursor does not expose a callable execute method.")
		execute_callable(query_sql, parameters)
		fetchall_callable: object = getattr(cursor_handle, "fetchall")
		if not callable(fetchall_callable):
			raise RuntimeError("Database cursor does not expose a callable fetchall method.")
		raw_result: object = fetchall_callable()
		fetched_rows: list[tuple[object, ...]] = []
		if isinstance(raw_result, list):
			for row_item in raw_result:
				if isinstance(row_item, tuple):
					fetched_rows.append(tuple(row_item))
				elif isinstance(row_item, list):
					fetched_rows.append(tuple(row_item))
		return fetched_rows
	finally:
		close_callable: object = getattr(cursor_handle, "close")
		if callable(close_callable):
			close_callable()