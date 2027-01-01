"""Test the log parser independently of the kernel and binary loader."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from verify_storage_repeat import verify, ORDER


class RepeatTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / "repeated-native.log"
        lines = ["mode=native"]
        for name in ["whisky_ntmm.ko", "driver_graph_test",
                     "storage_irp_semantic_test.sys", "storage_executive_semantic_test.sys"]:
            data = name.encode()
            (self.root / name).write_bytes(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
        for name in ORDER:
            lines.extend(["Standalone PE lifecycle PASS load=0/0 executable=1 unresolved=0 "
                          "entry=00000000 object=0x123 start=0/0 stop=0/0 unload_called=1 "
                          "image_unload=0/0 host_mask_restored=1",
                          f"native {name}_semantic_test.sys rc=0"])
        lines.extend(["refcnt=0", "mode=native clean_unload=1"])
        self.path.write_text("\n".join(lines))
        self.path.with_suffix(".dmesg").write_text(
            "whisky-audit native start\nlive token copies after rundown=0\nwhisky_ntmm: unloaded\n")

    def test_complete(self):
        verify(self.root, "native", self.root)

    def test_reject_last_occurrence(self):
        original = self.path.read_text()
        for before, after in [("image_unload=0/0", "image_unload=-1/16"),
                              ("entry=00000000", "entry=40000000"),
                              ("host_mask_restored=1", "host_mask_restored=0"),
                              ("unload_called=1", "unload_called=0"),
                              ("rc=0", "rc=1"), ("refcnt=0", "refcnt=1"),
                              ("storage_irp_semantic_test.sys rc=0", "other.sys rc=0")]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.path.write_text(after.join(original.rsplit(before, 1)))
                verify(self.root, "native", self.root)

    def test_reject_partial(self):
        lines = self.path.read_text().splitlines()
        self.path.write_text("\n".join(lines[:-4] + lines[-2:]))
        with self.assertRaises(ValueError):
            verify(self.root, "native", self.root)

    def test_reject_bad_hash(self):
        (self.root / "whisky_ntmm.ko").write_bytes(b"different")
        with self.assertRaises(ValueError):
            verify(self.root, "native", self.root)

    def test_reject_missing_mode(self):
        with self.assertRaises(FileNotFoundError):
            verify(self.root, "translated", self.root)


if __name__ == "__main__":
    unittest.main()
