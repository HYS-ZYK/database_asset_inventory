import pathlib
import sqlite3


def build_sqlite_fixture(database_path: pathlib.Path) -> None:
	"""
	@brief Creates tables, foreign keys, and sample rows for offline inventory scanning.
	@param database_path Destination SQLite database file path.
	"""

	database_path.parent.mkdir(parents=True, exist_ok=True)
	if database_path.exists():
		database_path.unlink()

	connection_handle: sqlite3.Connection = sqlite3.connect(str(database_path))
	try:
		connection_handle.execute("PRAGMA foreign_keys = ON;")

		connection_handle.execute(
			"""
			CREATE TABLE office_staff (
				staff_id INTEGER PRIMARY KEY,
				full_name TEXT NOT NULL,
				mobile TEXT NOT NULL,
				email TEXT NOT NULL,
				role_title TEXT NOT NULL
			);
			"""
		)

		connection_handle.execute(
			"""
			CREATE TABLE finance_ledger (
				ledger_id INTEGER PRIMARY KEY,
				staff_id INTEGER NOT NULL,
				amount_cny REAL NOT NULL,
				invoice_code TEXT NOT NULL,
				FOREIGN KEY (staff_id) REFERENCES office_staff (staff_id)
			);
			"""
		)

		connection_handle.execute(
			"""
			CREATE TABLE production_shift (
				shift_id INTEGER PRIMARY KEY,
				lead_staff_id INTEGER NOT NULL,
				handover_note TEXT NOT NULL,
				host_ipv4 TEXT NOT NULL,
				FOREIGN KEY (lead_staff_id) REFERENCES office_staff (staff_id)
			);
			"""
		)

		connection_handle.execute(
			"""
			CREATE TABLE research_experiment (
				experiment_id INTEGER PRIMARY KEY,
				owner_staff_id INTEGER NOT NULL,
				dataset_label TEXT NOT NULL,
				FOREIGN KEY (owner_staff_id) REFERENCES office_staff (staff_id)
			);
			"""
		)

		connection_handle.executemany(
			"INSERT INTO office_staff (staff_id, full_name, mobile, email, role_title) VALUES (?, ?, ?, ?, ?);",
			[
				(1, "Lin Wei", "13800138000", "lin.wei@example.org", "ops"),
				(2, "Chen Min", "13911112222", "chen.min@example.org", "analyst"),
			],
		)

		connection_handle.executemany(
			"INSERT INTO finance_ledger (ledger_id, staff_id, amount_cny, invoice_code) VALUES (?, ?, ?, ?);",
			[
				(101, 1, 12800.50, "INV-2026-001"),
				(102, 2, 6400.00, "INV-2026-002"),
			],
		)

		connection_handle.executemany(
			"INSERT INTO production_shift (shift_id, lead_staff_id, handover_note, host_ipv4) VALUES (?, ?, ?, ?);",
			[
				(201, 1, "notify field004@example.org before shift end", "10.20.30.40"),
			],
		)

		connection_handle.executemany(
			"INSERT INTO research_experiment (experiment_id, owner_staff_id, dataset_label) VALUES (?, ?, ?);",
			[
				(301, 2, "run_01_baseline"),
			],
		)

		connection_handle.commit()
	finally:
		connection_handle.close()


def main_entry_point() -> None:
	"""
	@brief CLI entry point for generating the fixture SQLite database.
	"""

	fixture_path: pathlib.Path = pathlib.Path(__file__).resolve().parent / "database_asset_fixture.sqlite3"
	build_sqlite_fixture(fixture_path)
	print(str(fixture_path))


if __name__ == "__main__":
	main_entry_point()