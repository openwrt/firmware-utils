#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Header, checksum and failure-path tests for realtek-cvimg.

python3 tests/test_realtek_cvimg.py build/realtek-cvimg
"""

import argparse
import os
from pathlib import Path
import resource
import signal
import struct
import subprocess
import tempfile
import unittest


class RealtekCvimgTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="test-cvimg-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.input = self.dir / "input.bin"
        self.output = self.dir / "output.img"

    def run_tool(self, *args, success=True, preexec_fn=None):
        result = subprocess.run([str(BINARY), *map(str, args)],
                                capture_output=True, timeout=30,
                                preexec_fn=preexec_fn)
        self.assertNotIn(b"Sanitizer", result.stderr)
        self.assertNotIn(b"runtime error:", result.stderr)
        self.assertEqual(result.returncode, 0 if success else 1,
                         result.stderr.decode(errors="replace"))
        return result

    def build(self, mode, payload, start=0x80500000, burn=0x80000000, *extra):
        self.input.write_bytes(payload)
        self.run_tool(mode, self.input, self.output,
                      "%x" % start, "%x" % burn, *extra)
        return self.output.read_bytes()

    @staticmethod
    def wordsum(data):
        if len(data) % 2:
            data += b"\0"
        return sum(struct.unpack(">%dH" % (len(data) // 2), data)) & 0xffff

    @staticmethod
    def sum32(data):
        assert len(data) % 4 == 0
        return sum(struct.unpack(">%dI" % (len(data) // 4), data)) & 0xffffffff

    def check_header(self, image, payload, start=0x80500000, burn=0x80000000):
        sig, h_start, h_burn, h_len = struct.unpack(">4sIII", image[:16])
        self.assertEqual(len(image),
                         16 + len(payload) + 2 + (len(payload) % 2))
        self.assertEqual(h_start, start)
        self.assertEqual(h_burn, burn)
        self.assertEqual(h_len, len(image) - 16)
        self.assertEqual(self.wordsum(image[16:16 + h_len]), 0)
        return sig

    @staticmethod
    def elf_header(entry, data=2):
        hdr = bytearray(52)
        hdr[0:4] = b"\x7fELF"
        hdr[4] = 1  # ELFCLASS32
        hdr[5] = data
        hdr[6] = 1
        hdr[24:28] = struct.pack(">I", entry)
        return bytes(hdr)

    def test_header_and_checksum(self):
        for length in (0, 1, 2, 3, 16, 17, 639, 640, 641):
            with self.subTest(length=length):
                payload = bytes((i * 7) & 0xff for i in range(length))
                self.assertEqual(self.check_header(self.build("linux", payload),
                                                   payload), b"cs6c")

    def test_signatures(self):
        payload = b"payload"
        self.assertEqual(self.check_header(self.build("boot", payload), payload),
                         b"boot")
        self.assertEqual(self.check_header(self.build("linux-ro", payload),
                                           payload), b"cr6c")
        self.assertEqual(self.check_header(
            self.build("signature", payload, 0x80500000, 0x80000000, "WXYZ"),
            payload), b"WXYZ")

    def test_root_span(self):
        payload = bytes(range(256)) * 3
        image = self.build("root", payload)
        self.assertEqual(self.check_header(image, payload), b"r6cr")
        fs_len = struct.unpack(">I", image[24:28])[0]
        self.assertEqual(fs_len, len(image) - 16 - 2 - 640)

    def test_vmlinux(self):
        payload = bytes((i * 3) & 0xff for i in range(17))
        self.input.write_bytes(payload)
        self.run_tool("vmlinux", self.input, self.output)
        image = self.output.read_bytes()
        padding = struct.unpack(">I", image[:4])[0]
        self.assertEqual((len(image) - 8) % 4, 0)
        self.assertEqual(self.sum32(image[4:]), 0)
        self.assertEqual(image[4:4 + len(payload)], payload)
        self.assertIn(padding, (1, 2, 3, 4))

    def test_vmlinuxhdr(self):
        payload = bytes((i * 3) & 0xff for i in range(17))
        elf = self.dir / "test.elf"
        elf.write_bytes(self.elf_header(0x80500000))
        self.input.write_bytes(payload)
        self.run_tool("vmlinuxhdr", self.input, self.output, elf)
        image = self.output.read_bytes()
        self.assertEqual(struct.unpack(">I", image[4:8])[0], 0x80500000)
        self.assertEqual(self.sum32(image[8:]), 0)
        self.assertEqual(image[8:8 + len(payload)], payload)

    def test_vmlinuxhdr_rejects_bad_elf(self):
        self.input.write_bytes(b"x" * 16)
        junk = self.dir / "junk.bin"
        junk.write_bytes(b"x" * 100)
        self.run_tool("vmlinuxhdr", self.input, self.output, junk,
                      success=False)
        le = self.dir / "le.elf"
        le.write_bytes(self.elf_header(0x80500000, data=1))
        self.run_tool("vmlinuxhdr", self.input, self.output, le, success=False)

    def test_root_too_short(self):
        self.input.write_bytes(bytes(639))
        self.run_tool("root", self.input, self.output, "80500000", "80000000",
                      success=False)
        self.assertFalse(self.output.exists())

    def test_signature_length(self):
        self.input.write_bytes(b"x")
        self.run_tool("signature", self.input, self.output, "80500000",
                      "80000000", "abc", success=False)

    def test_bad_addresses(self):
        self.input.write_bytes(b"x" * 16)
        for start in ("zz", "0x80500000zz"):
            self.run_tool("linux", self.input, self.output, start,
                          "80000000", success=False)
        self.run_tool("size_chk", self.input, "zz", success=False)
        self.run_tool("size_chk", self.input, "7fffffff", success=False)

    def test_no_args(self):
        self.run_tool(success=False)

    def test_fix_chksum(self):
        for length in (2, 4, 18, 100, 1000):
            with self.subTest(length=length):
                payload = bytes((i * 5) & 0xff for i in range(length))
                image = struct.pack(">4sIII", b"cs6c", 0x80500000,
                                    0x80000000, length) + payload + b"\0" * 4
                self.input.write_bytes(image)
                self.run_tool("fix_chksum", self.input, self.output)
                out = self.output.read_bytes()
                self.assertEqual(struct.unpack(">I", out[12:16])[0], length)
                self.assertEqual(self.wordsum(out[16:16 + length]), 0)

    def test_fix_chksum_rejects_bad_length(self):
        for length in (1, 3, 1000000):
            with self.subTest(length=length):
                image = struct.pack(">4sIII", b"cs6c", 0, 0, length) + bytes(16)
                self.input.write_bytes(image)
                self.run_tool("fix_chksum", self.input, self.output,
                              success=False)

    def test_short_write(self):
        self.input.write_bytes(bytes(10000))

        def limit():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024))

        self.run_tool("linux", self.input, self.output, "80500000", "80000000",
                      success=False, preexec_fn=limit)

    def test_output_mode(self):
        self.input.write_bytes(b"x" * 16)
        self.run_tool("linux", self.input, self.output, "80500000", "80000000",
                      preexec_fn=lambda: os.umask(0o022))
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o644)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    BINARY = args.binary.resolve()
    unittest.main(argv=[__file__], verbosity=2)
