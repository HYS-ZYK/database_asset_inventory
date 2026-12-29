import unittest

from database_asset_inventory import models
from database_asset_inventory.detectors import column_name_rules
from database_asset_inventory.detectors import sample_value_rules


class DetectorTests(unittest.TestCase):
	"""
	@brief Verifies schema and sample findings with redaction.
	"""

	def test_column_name_detector_matches_mobile(self) -> None:
		"""
		@brief Checks high-severity match on mobile column names.
		"""

		column_meta: models.ColumnMetadata = models.ColumnMetadata(
			table_name="office_staff",
			column_name="mobile",
			data_type="TEXT",
		)
		detector: column_name_rules.ColumnNameDetector = (
			column_name_rules.ColumnNameDetector()
		)
		findings: list[models.SensitivityFinding] = detector.evaluate_column(column_meta, [])
		self.assertTrue(findings)
		self.assertEqual(findings[0].severity, models.RiskSeverity.HIGH)

	def test_sample_value_detector_masks_email(self) -> None:
		"""
		@brief Checks email detection and evidence masking.
		"""

		column_meta: models.ColumnMetadata = models.ColumnMetadata(
			table_name="production_shift",
			column_name="handover_note",
			data_type="TEXT",
		)
		detector: sample_value_rules.SampleValueDetector = (
			sample_value_rules.SampleValueDetector()
		)
		findings: list[models.SensitivityFinding] = detector.evaluate_column(
			column_meta,
			["notify field004@example.org"],
		)
		self.assertTrue(findings)
		self.assertNotIn("field004@example.org", findings[0].masked_evidence)

	def test_sample_value_detector_matches_china_mobile(self) -> None:
		"""
		@brief Checks mobile regex detection on unmasked sample values.
		"""

		column_meta: models.ColumnMetadata = models.ColumnMetadata(
			table_name="office_staff",
			column_name="mobile",
			data_type="TEXT",
		)
		detector: sample_value_rules.SampleValueDetector = (
			sample_value_rules.SampleValueDetector()
		)
		findings: list[models.SensitivityFinding] = detector.evaluate_column(
			column_meta,
			["13800138000"],
		)
		self.assertTrue(findings)
		self.assertEqual(findings[0].rule_identifier, "SAMPLE.CONTACT.CHINA_MOBILE")
		self.assertNotIn("13800138000", findings[0].masked_evidence)

	def test_sample_value_detector_matches_email_in_note(self) -> None:
		"""
		@brief Checks email regex detection inside free-text notes.
		"""

		column_meta: models.ColumnMetadata = models.ColumnMetadata(
			table_name="production_shift",
			column_name="handover_note",
			data_type="TEXT",
		)
		detector: sample_value_rules.SampleValueDetector = (
			sample_value_rules.SampleValueDetector()
		)
		findings: list[models.SensitivityFinding] = detector.evaluate_column(
			column_meta,
			["notify field004@example.org before shift end"],
		)
		self.assertTrue(findings)
		self.assertEqual(findings[0].rule_identifier, "SAMPLE.CONTACT.EMAIL")
		self.assertNotIn("field004@example.org", findings[0].masked_evidence)