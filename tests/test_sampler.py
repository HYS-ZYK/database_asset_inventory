import pathlib
import tempfile
import unittest

from database_asset_inventory import configuration
from database_asset_inventory import connector
from database_asset_inventory import models
from database_asset_inventory import sampler


class SamplerTests(unittest.TestCase):
	"""
	@brief Verifies bounded sampling and redaction isolation.
	"""

	def test_collect_table_samples_isolates_raw_and_redacted(self) -> None:
		"""
		@brief Ensures raw_column_samples retains unmasked text while column_samples is redacted.
		"""

		with tempfile.TemporaryDirectory() as temporary_directory:
			database_path: pathlib.Path = pathlib.Path(temporary_directory) / "sample_test.sqlite3"
			sqlite_connector: connector.SqliteConnector = connector.SqliteConnector(
				configuration.DatabaseConnectionSettings(
					backend=models.DatabaseBackend.SQLITE,
					sqlite_path=database_path,
				)
			)
			sqlite_connector.connect()
			try:
				connection_handle = sqlite_connector._require_connection()
				connection_handle.execute(
					"CREATE TABLE staff_contact (staff_id INTEGER PRIMARY KEY, mobile TEXT NOT NULL);"
				)
				connection_handle.execute(
					"INSERT INTO staff_contact (staff_id, mobile) VALUES (1, '13800138000');"
				)
				connection_handle.commit()

				columns: list[models.ColumnMetadata] = sqlite_connector.fetch_column_metadata(
					"staff_contact"
				)
				outcome: sampler.SamplingOutcome = sampler.collect_table_samples(
					database_connector=sqlite_connector,
					table_name="staff_contact",
					columns=columns,
					sampling_settings=configuration.SamplingSettings(),
					filter_settings=configuration.FilterSettings(),
					redact_enabled=True,
				)
			finally:
				sqlite_connector.close()

			self.assertEqual(outcome.raw_column_samples["mobile"], ["13800138000"])
			self.assertNotIn("13800138000", outcome.column_samples["mobile"][0])