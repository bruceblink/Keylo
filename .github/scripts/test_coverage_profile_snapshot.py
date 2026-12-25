import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from coverage_profile_snapshot import record


class CoverageProfileSnapshotTest(unittest.TestCase):
    def test_tracks_new_changed_removed_profiles_without_mutating_them(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profiles = root / "target"
            profiles.mkdir()
            state = root / "state.json"
            good = profiles / "Keylo-123-456_0.profraw"
            bad = profiles / "Keylo-124-456_0.profraw"
            prefix = bytes.fromhex("8172666f72706cff0b00000000000000")
            good.write_bytes(prefix + b"payload")
            bad.write_bytes(b"")
            (profiles / "unrelated.txt").write_text("ignored")

            def capture(phase):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    record(profiles, state, phase)
                return [json.loads(line) for line in output.getvalue().splitlines()]

            first = capture("tests")
            self.assertEqual(first[0], {"coverage_phase": "tests", "profile_count": 2})
            self.assertEqual(first[1]["header_hex"], prefix.hex())
            self.assertEqual(first[2]["bytes"], 0)
            self.assertEqual(first[2]["header_hex"], "")
            self.assertEqual(good.read_bytes(), prefix + b"payload")
            self.assertEqual(bad.read_bytes(), b"")
            self.assertEqual(len(capture("unchanged")), 1)

            bad.write_bytes(b"corrupt prefix")
            good.unlink()
            last = capture("acceptance")
            self.assertEqual(last[1]["profile"], bad.name)
            self.assertEqual(last[1]["header_hex"], b"corrupt prefix".hex())
            self.assertEqual(last[2], {"profile": good.name, "removed": True})
            self.assertEqual(bad.read_bytes(), b"corrupt prefix")


if __name__ == "__main__":
    unittest.main()
