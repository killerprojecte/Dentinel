from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from dentinel.common import sha256
from dentinel.license_state import plan
from dentinel.oci import BINARY_PATH_V2, Image
from dentinel.patcher import EnterpriseStatePatcher, verify_candidate
from dentinel.rust_license_state import EXTRA_EDIT_COUNT, RECIPE, RULES, locate
from dentinel import pipeline
from test_oci import entry, make_image


STATUS_JSON_SYMBOL = "_RNvMs7_Cs71Vx9GzW1ed_22exotdb_license_runtimeNtB5_14LicenseRuntime11status_json"
STATUS_STR_SYMBOL = "_RNvMs1_Cs71Vx9GzW1ed_22exotdb_license_runtimeNtB5_15LicenseSnapshot10status_str"
SUMMARY_SYMBOL = (
    "_RNCNvXs3_NtCs3Pvm2lOHx49_4axum7handlerNvNtNtCsl8sABURxKSA_15altcha_sentinel7license3api7summary"
    "INtB7_7HandlerTNtNtNtCseRsK55AswKJ_9axum_core7extract7private8ViaPartsINtNtNtB9_7extract5state5StateNtNtBG_4http8AppStateENtNtBG_4auth8AuthUserEB37_E4call0BG_.llvm.6609833555778777169"
)
LOG_STATE_LINE_SYMBOL = "_RNvMs7_Cs71Vx9GzW1ed_22exotdb_license_runtimeNtB5_14LicenseRuntime14log_state_line"
FROM_STR_SYMBOL = "_RINvNtCsi7dgcwrf8LW_10serde_json2de8from_strNtNtB4_5value5ValueECsbiNJDWeyK3j_15altcha_sentinel"
TO_OWNED_SYMBOL = "_RNvXs2_NtCs5SeityxpVkl_5alloc3streNtNtB7_6borrow7ToOwned8to_owned"

SUMMARY_BODY = bytearray(b"\x90" * 0x600)
SUMMARY_BODY[0x3A4:0x3AD] = bytes.fromhex("83b8a800000002751f")
SUMMARY_BODY[0x3CC:0x3D3] = bytes.fromhex("488b8868020000")
SUMMARY_BODY[0x3E2:0x402] = bytes.fromhex(
    "4c8d2d000000004d63648d00480540010000488d7c24104889c6ff1500000000"
)

SYMBOLS_AND_ORIG = (
    ("_RNvMs3_NtCsAbCd123456_14exotdb_license12entitlementsNtB5_12Entitlements3has", b"\x55\x41\x57\x41\x56\x48\x83\xec\x10\xc3"),
    ("_RNvMs3_NtCsAbCd123456_14exotdb_license12entitlementsNtB5_12Entitlements5limit", b"\x55\x41\x57\x41\x56\x48\x83\xec\x20\xc3"),
    ("_RNvMs0_NtCsZyXw987654_15altcha_sentinel7licenseNtB5_7License10serves_api", b"\x41\x56\x53\x50\x48\x89\xfb\xc3"),
    ("_RNvMs1_CsQmNp112233_22exotdb_license_runtimeNtB5_15LicenseSnapshot10db_allowed", b"\x55\x41\x57\x41\x56\x48\x83\xec\x08\xc3"),
    ("_RNvMs7_CsQmNp112233_22exotdb_license_runtimeNtB5_14LicenseRuntime10is_standby", b"\x53\x48\x8b\x9f\x58\x01\x00\x00\xc3"),
    ("_RNvMs7_CsQmNp112233_22exotdb_license_runtimeNtB5_14LicenseRuntime16spawn_background", b"\x41\x56\x53\x48\x81\xec\x10\x00\x00\x00\xc3"),
)

EXTRA_SYMBOLS = (
    (STATUS_JSON_SYMBOL, bytes.fromhex("554157415641554154534881ec180100") + b"\x90" * (4096 - 16)),
    (STATUS_STR_SYMBOL, bytes.fromhex("83bf9800000002") + b"\x90" * (64 - 7)),
    (SUMMARY_SYMBOL, bytes(SUMMARY_BODY)),
    (LOG_STATE_LINE_SYMBOL, b"\x55" + b"\x90" * 31),
    (FROM_STR_SYMBOL, b"\xc3"),
    (TO_OWNED_SYMBOL, b"\xc3"),
)


def make_rust_elf(
    symbols=SYMBOLS_AND_ORIG,
    *,
    extra_symbols=EXTRA_SYMBOLS,
    text_vaddr: int = 0x1000,
    sh_flags: int = 0x6,
) -> bytes:
    """Build a minimal valid ELF64 x86-64 binary with .text, .symtab, .strtab, .shstrtab."""
    shstrtab = bytearray(b"\0.text\0.symtab\0.strtab\0.shstrtab\0")
    strtab = bytearray(b"\0")
    text = bytearray()
    symtab = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))  # STN_UNDEF
    for name, body in (*symbols, *extra_symbols):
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
        self.assertEqual(len(recipe.edits), len(RULES) + EXTRA_EDIT_COUNT)
        self.assertEqual(
            {entry.name for entry in recipe.entries},
            {rule.name for rule in RULES} | {
                "licensed_status_json", "snapshot_status_str_valid", "summary_force_licensed_path",
                "summary_status_valid", "summary_licensed_identity", "suppress_baseline_state_log",
            },
        )
        result = EnterpriseStatePatcher().apply(self.source, self.output, sha256(self.source))
        changed = self.output.read_bytes()
        self.assertEqual(len(changed), len(original))
        self.assertTrue(result.functional_patch_applied)
        self.assertEqual(result.details["recipe"], RECIPE)
        self.assertEqual(result.details["match_count"], len(recipe.edits))
        self.assertTrue(result.details["vendor_crypto_unchanged"])
        self.assertTrue(result.details["license_network_disabled"])
        self.assertFalse(result.details["background_license_refresh"])
        self.assertTrue(result.details["baseline_state_log_suppressed"])
        local_state = result.details["local_state"]
        self.assertEqual(local_state["plan"], "enterprise")
        self.assertEqual(local_state["status"], "active")
        self.assertEqual(local_state["source"], "licensed")
        self.assertIn("exotdb.backend.postgres", local_state["features"])
        self.assertIn("audit_logs", local_state["features"])
        self.assertTrue(all(value == -1 for value in local_state["limits"].values()))
        self.assertIn(b'"status":"active"', changed)
        self.assertIn(b'"plan":"enterprise"', changed)
        self.assertIn(b'"accounts":"unlimited"', changed)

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

    def test_dynamic_location_survives_shifted_offsets_and_new_symbol_hashes(self):
        # Simulate a future compiler/source layout: different impl indices, crate hashes,
        # no .llvm.<id> suffix, different prologues, shifted summary offsets, different
        # struct field displacements, jump distance, stack slot offset, and r15 (31B slot)
        # instead of r13 (32B slot), matching the real v2.0.0-beta.3 codegen difference.
        shifted_summary = bytearray(b"\x90" * 0x500)
        branch_pos = 0x120
        rel_jump = 0x25
        status_pos = branch_pos + 9 + rel_jump
        identity_pos = status_pos + 7 + 0x14
        shifted_summary[branch_pos:branch_pos + 9] = (
            b"\x83\xb8" + struct.pack("<I", 0xD0) + b"\x02\x75" + bytes([rel_jump])
        )
        shifted_summary[status_pos:status_pos + 7] = b"\x48\x8b\x88" + struct.pack("<I", 0x310)
        shifted_summary[identity_pos:identity_pos + 31] = (
            b"\x4c\x8d\x3d\x11\x22\x33\x44"       # lea r15, [rip+disp32]
            b"\x4d\x63\x24\x8f"                   # movsxd r12, dword [r15+rcx*4] (4B)
            b"\x48\x05" + struct.pack("<I", 0x188)
            + b"\x48\x8d\x7c\x24\x28"
            b"\x48\x89\xc6"
            b"\xff\x15\x55\x66\x77\x88"
        )

        alt_extra = (
            ("_RNvMs99_CsNewHash0001_22exotdb_license_runtimeNtB9_14LicenseRuntime11status_json", b"\x41\x57" + b"\x90" * (4096 - 2)),
            ("_RNvMs12_CsNewHash0001_22exotdb_license_runtimeNtB9_15LicenseSnapshot10status_str", b"\x83\xbf\xc0\x00\x00\x00\x02" + b"\x90" * (64 - 7)),
            (
                "_RNCNvXs9_NtCsAxumHash99_4axum7handlerNvNtNtCsSentHash99_15altcha_sentinel7license3api7summary"
                "INtB7_7HandlerTE4call0BG_",
                bytes(shifted_summary),
            ),
            ("_RNvMs99_CsNewHash0001_22exotdb_license_runtimeNtB9_14LicenseRuntime14log_state_line", b"\x41\x56" + b"\x90" * 30),
            ("_RINvNtCsSerdeHash9_10serde_json2de8from_strNtNtB4_5value5ValueECsSentHash99_15altcha_sentinel", b"\xc3"),
            ("_RNvXs8_NtCsAllocHash9_5alloc3streNtNtB7_6borrow7ToOwned8to_owned", b"\xc3"),
        )
        alt_bin = make_rust_elf(extra_symbols=alt_extra)
        alt_src = self.root / "alt-sentinel"
        alt_out = self.root / "alt-patched"
        alt_src.write_bytes(alt_bin)

        recipe = locate(alt_bin)
        by_name = {entry.name: entry for entry in recipe.entries}
        self.assertEqual(by_name["summary_force_licensed_path"].replacement[2:6], struct.pack("<I", 0xD0))
        self.assertEqual(by_name["summary_force_licensed_path"].replacement[7], 0xEB)
        self.assertEqual(by_name["summary_force_licensed_path"].replacement[8], rel_jump)
        # Reused r15 ModRM (0x3D), dynamic stack slot displacement (0x28), and 31B compact encoding.
        identity_repl = by_name["summary_licensed_identity"].replacement
        self.assertEqual(len(identity_repl), 31)
        self.assertEqual(identity_repl[:3], b"\x4c\x8d\x3d")
        self.assertEqual(identity_repl[10:15], b"\x48\x8d\x7c\x24\x28")
        self.assertEqual(identity_repl[-1:], b"\x90")

        EnterpriseStatePatcher().apply(alt_src, alt_out, sha256(alt_src))
        with self.assertRaisesRegex(ValueError, "already enterprise-state patched"):
            plan(alt_out)
