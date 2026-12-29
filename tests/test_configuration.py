import pathlib
import unittest

from database_asset_inventory import configuration
from database_asset_inventory import models


class ConfigurationTests(unittest.TestCase):
	"""
	@brief Verifies configuration parsing defaults and overrides.
	"""

	def test_load_configuration_from_file(self) -> None:
		"""
		@brief Ensures configuration.toml parses backend and sampling values.
		"""

		project_root: pathlib.Path = pathlib.Path(__file__).resolve().parent.parent
		config_path: pathlib.Path = project_root / "configuration.toml"
		loaded: configuration.ApplicationConfiguration = (
			configuration.load_configuration_from_file(config_path)
		)
		self.assertEqual(loaded.database.backend, models.DatabaseBackend.SQLITE)
		self.assertGreater(loaded.sampling.rows_per_table, 0)