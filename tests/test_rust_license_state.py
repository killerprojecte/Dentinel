from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from dentinel.common import sha256
from dentinel.license_state import plan
from dentinel.oci import BINARY_PATH_V2, Image
from dentinel.patcher import EnterpriseStatePatcher, verify_candidate
from dentinel.rust_license_state import RECIPE, RULES, locate
from dentinel import pipeline
from test_oci import entry, make_image


SYMBOLS_AND_ORIG = (
    ("_RNvMs3_NtCsAbCd123456_14exotdb_license12entitlementsNtB5_12Entitlements3has", b"\x55\x41\x57\x41\x56\x48\x83\xec\x10\xc3"),
    ("_RNvMs3_NtCsAbCd123456_14exotdb_license12entitlementsNtB5_12Entitlements5limit", b"\x55\x41\x57\x41\x56\x48\x83\xec\x20\xc3"),
    ("_RNvMs0_NtCsZyXw987654_15altcha_sentinel7licenseNtB5_7License10serves_api", b"\x41\x56\x53\x50\x48\x89\xfb\xc3"),
    ("_RNvMs1_CsQmNp112233_22exotdb_license_runtimeNtB5_15LicenseSnapshot10db_allowed", b"\x55\x41\x57\x41\x56\x48\x83\xec\x08\xc3"),
    ("_RNvMs7_CsQmNp112233_22exotdb_license_runtimeNtB5_14LicenseRuntime10is_standby", b"\x53\x48\x8b\x9f\x58\x01\x00\x00\xc3"),
    ("_RNvMs7_CsQmNp112233_22exotdb_license_runtimeNtB5_14LicenseRuntime16spawn_background", b"\x41\x56\x53\x48\x81\xec\x10\x00\x00\x00\xc3"),
)


def make_rust_elf(symbols=SYMBOLS_AND_ORIG, *, text_vaddr: int = 0x1000, sh_flags: int = 0x6) -> bytes:
    """Build a minimal valid ELF64 x86-64 binary with .text, .symtab, .strtab, .shstrtab."""
    shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    strtab = bytearray(b"\0")
    text = bytearray()
    symtab = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))  # STN_UNDEF
    for name, body in symbols:
        name_off = len(strtab)
        strtab += name.encode("ascii") + b"\0"
        func_off = len(text)
        text += body + b"\x90" * 4
        vaddr = text_vaddr + func_off
        symtab += struct.pack("<IBBHQQ", name_off, 0x12, 0, 1, vaddr, len(body))

    phdr_size = 56
    text_off = 64 + phdr_size
    sym_off = text_off + len(text)
    str_off = sym_off + len(symtab)
    shstr_off = str_off + len(strtab)
    shoff = shstr_off + len(shstrtab)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\0" * 9,
        3,  # ET_DYN
        62,  # EM_X86_64
        1,
        text_vaddr,
        64,  # e_phoff
        shoff,
        0,
        64,
        56,
        1,  # e_phnum
        64,
        5,
        4,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, text_off, text_vaddr, text_vaddr, len(text), len(text), 0x1000)
    shdrs = b"".join([
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", 1, 1, sh_flags, text_vaddr, text_off, len(text), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", 7, 2, 0, 0, sym_off, len(symtab), 3, 1, 8, 24),
        struct.pack("<IIQQQQIIQQ", 15, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", 23, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0),
    ])
    return ehdr + phdr + bytes(text) + bytes(symtab) + bytes(strtab) + shstrtab + shdrs


class RustLicenseStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "altcha-sentinel"
        self.source.write_bytes(make_rust_elf())
        self.output = self.root / "patched"

    def test_patch_and_verify_changes_only_target_prologues(self):
        original = self.source.read_bytes()
        recipe = plan(self.source)
        self.assertEqual(len(recipe.edits), len(RULES))
        result = EnterpriseStatePatcher().apply(self.source, self.output, sha256(self.source))
        changed = self.output.read_bytes()
        self.assertEqual(len(changed), len(original))
        self.assertTrue(result.functional_patch_applied)
        self.assertEqual(result.details["recipe"], RECIPE)
        self.assertEqual(result.details["match_count"], len(RULES))
        self.assertTrue(result.details["vendor_crypto_unchanged"])
        self.assertTrue(result.details["license_network_disabled"])
        self.assertFalse(result.details["background_license_refresh"])

        expected = bytearray(original)
        for offset, old, new in recipe.edits:
            self.assertEqual(original[offset:offset + len(old)], old)
            expected[offset:offset + len(new)] = new
        self.assertEqual(changed, bytes(expected))

        verified = verify_candidate(self.source, self.output, "enterprise-state")
        self.assertEqual(verified["output_sha256"], result.output_sha256)

    def test_already_patched_and_partially_patched_are_rejected(self):
        EnterpriseStatePatcher().apply(self.source, self.output, sha256(self.source))
        with self.assertRaisesRegex(ValueError, "already enterprise-state patched"):
            plan(self.output)

        partial = bytearray(self.source.read_bytes())
        recipe = plan(self.source)
        offset, _, replacement = recipe.edits[0]
        partial[offset:offset + len(replacement)] = replacement
        partial_path = self.root / "partial"
        partial_path.write_bytes(partial)
        with self.assertRaisesRegex(ValueError, "partially enterprise-state patched"):
            plan(partial_path)

    def test_missing_or_duplicate_symbol_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Expected exactly one Rust license symbol"):
            locate(make_rust_elf(SYMBOLS_AND_ORIG[:-1]))
        with self.assertRaisesRegex(ValueError, "Expected exactly one Rust license symbol"):
            locate(make_rust_elf(SYMBOLS_AND_ORIG + (SYMBOLS_AND_ORIG[0],)))

    def test_non_executable_section_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not in an executable PROGBITS section"):
            locate(make_rust_elf(sh_flags=0x2))

    def test_extract_and_repack_v2_layout_without_start_sh(self):
        work = self.root / "work-v2"
        binary = make_rust_elf()
        base = Image(make_image(work / "upstream", [[entry(BINARY_PATH_V2, binary)]]))
        lock = {"digest": base.digest, "platform": "linux/amd64"}
        metadata = pipeline.extract(base.root, work / "original", lock)
        self.assertEqual(metadata["binary"]["path"], BINARY_PATH_V2)
        self.assertNotIn("startup", metadata)
        self.assertTrue((work / "original" / "altcha-sentinel").is_file())
        self.assertFalse((work / "original" / "start.sh").exists())

        patch_report = pipeline.patch(work / "original", work / "patched", mode="enterprise-state")
        self.assertEqual(patch_report["details"]["recipe"], RECIPE)

        repack_report = pipeline.rebuild(work)
        self.assertEqual(repack_report["mode"], "enterprise-state")
        self.assertTrue(repack_report["functional_patch_applied"])
