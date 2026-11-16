from contextlib import closing
import json
from pathlib import Path
import tempfile
import unittest

from db import connect_database, init_mail_db, latest_messages, load_customers


class DatabaseTests(unittest.TestCase):
    def test_missing_read_does_not_create_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "missing.db"
            for read in (load_customers, latest_messages):
                with self.assertRaises(FileNotFoundError):
                    read(path)
            self.assertFalse(path.exists())

    def test_latest_ten_use_received_time_and_stable_ties(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "captured.db"
            with closing(connect_database(path)) as connection:
                init_mail_db(connection)
                for number in range(12, 0, -1):
                    connection.execute(
                        """INSERT INTO captured_emails
                        (mailpit_id, recipients, received_at, fetched_at, raw_json)
                        VALUES (?, ?, ?, ?, ?)""",
                        (
                            str(number),
                            json.dumps([{"Name": "Demo", "Address": "demo@example.test"}]),
                            f"2026-01-{number:02d}T00:00:00.000000+00:00",
                            "2026-02-01T00:00:00.000000+00:00",
                            "{}",
                        ),
                    )
                connection.commit()
            messages = latest_messages(path)
            self.assertEqual([row["mailpit_id"] for row in messages], [str(i) for i in range(12, 2, -1)])
            self.assertEqual(messages[0]["recipients"][0]["Address"], "demo@example.test")
            with closing(connect_database(path)) as connection:
                connection.execute(
                    """INSERT INTO captured_emails
                    (mailpit_id, received_at, fetched_at, raw_json) VALUES (?, ?, ?, ?)""",
                    ("tie", messages[0]["received_at"], messages[0]["fetched_at"], "{}"),
                )
                connection.commit()
            self.assertEqual(latest_messages(path, 1)[0]["mailpit_id"], "tie")


if __name__ == "__main__":
    unittest.main()
