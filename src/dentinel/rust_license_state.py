"""Symbol-verified local-state recipe for Sentinel 2.x native Rust ELF64 binaries.

Locates exact license gatekeeper functions through the ELF64 symbol table
(.symtab/.strtab) and replaces only their short entry sequences in place while
preserving binary size, section layout, and vendor cryptographic verification.
"""

from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass

RECIPE = "dentinel-enterprise-state-v2"
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHF_EXECINSTR = 0x4
STT_FUNC = 2
MAX_SECTIONS = 4096

FEATURES = (
    "audit_logs",
    "clickhouse",
    "ldap",
    "oauth",
    "olap_request_logs",
)
LIMITS = (
    "accounts",
    "api_keys",
    "security_groups",
    "users",
)


@dataclass(frozen=True)
class PatchRule:
    name: str
    pattern: re.Pattern[str]
    replacement: bytes
    description: str


RULES: tuple[PatchRule, ...] = (
    PatchRule(
        name="entitlements_has",
        pattern=re.compile(r"_RNvMs\d+_NtCs[A-Za-z0-9]+_14exotdb_license12entitlementsNtB\d+_12Entitlements3has\Z"),
        replacement=b"\xb0\x01\xc3",  # mov al, 1; ret (true)
        description="Return true for all entitlement feature checks",
    ),
    PatchRule(
        name="entitlements_limit",
        pattern=re.compile(r"_RNvMs\d+_NtCs[A-Za-z0-9]+_14exotdb_license12entitlementsNtB\d+_12Entitlements5limit\Z"),
        replacement=b"\xb8\x01\x00\x00\x00\x31\xd2\xc3",  # mov eax, 1; xor edx, edx; ret (Limit::Unlimited)
        description="Return Limit::Unlimited for all entitlement limit checks",
    ),
    PatchRule(
        name="license_serves_api",
        pattern=re.compile(r"_RNvMs\d+_NtCs[A-Za-z0-9]+_15altcha_sentinel7licenseNtB\d+_7License10serves_api\Z"),
        replacement=b"\x31\xc0\x31\xd2\xc3",  # xor eax, eax; xor edx, edx; ret (None)
        description="Allow API serving regardless of license status",
    ),
    PatchRule(
        name="snapshot_db_allowed",
        pattern=re.compile(r"_RNvMs\d+_Cs[A-Za-z0-9]+_22exotdb_license_runtimeNtB\d+_15LicenseSnapshot10db_allowed\Z"),
        replacement=b"\xb0\xff\xc3",  # mov al, 0xff; ret (None)
        description="Allow all configured database backends",
    ),
    PatchRule(
        name="runtime_is_standby",
        pattern=re.compile(r"_RNvMs\d+_Cs[A-Za-z0-9]+_22exotdb_license_runtimeNtB\d+_14LicenseRuntime10is_standby\Z"),
        replacement=b"\x31\xc0\xc3",  # xor eax, eax; ret (false)
        description="Never enter standby mode waiting for an instance slot",
    ),
    PatchRule(
        name="runtime_spawn_background",
        pattern=re.compile(r"_RNvMs\d+_Cs[A-Za-z0-9]+_22exotdb_license_runtimeNtB\d+_14LicenseRuntime16spawn_background\Z"),
        replacement=b"\xc3",  # ret
        description="Disable background license refresh and network checks",
    ),
)


@dataclass(frozen=True)
class _Section:
    index: int
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_entsize: int


@dataclass(frozen=True)
class ByteEdit:
    name: str
    symbol: str
    virtual_address: int
    offset: int
    original: bytes
    replacement: bytes
    description: str


@dataclass(frozen=True)
class RustStatePatch:
    entries: tuple[ByteEdit, ...]

    @property
    def edits(self) -> tuple[tuple[int, bytes, bytes], ...]:
        return tuple((item.offset, item.original, item.replacement) for item in self.entries)

    def details(self) -> dict:
        return {
            "recipe": RECIPE,
            "match_count": len(self.entries),
            "changes": [
                {
                    "name": item.name,
                    "symbol": item.symbol,
                    "virtual_address": item.virtual_address,
                    "offset": item.offset,
                    "length": len(item.original),
                    "before_sha256": hashlib.sha256(item.original).hexdigest(),
                    "after_sha256": hashlib.sha256(item.replacement).hexdigest(),
                }
                for item in self.entries
            ],
            "discovered_features": list(FEATURES),
            "discovered_limits": list(LIMITS),
            "local_state": {
                "id": "dentinel-local",
                "plan": "enterprise",
                "support": "enterprise",
                "features": {name: True for name in FEATURES},
                "limits": {name: -1 for name in LIMITS},
                "trial": False,
                "vendor_signed": False,
            },
            "background_license_refresh": False,
            "license_network_disabled": True,
            "vendor_crypto_unchanged": True,
            "file_size_preserved": True,
        }


def _span(data, offset: int, size: int, end: int | None = None) -> None:
    limit = len(data) if end is None else min(len(data), end)
    if offset < 0 or size < 0 or offset > limit or size > limit - offset:
        raise ValueError("Truncated or out-of-bounds ELF64 data")


def _cstr(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        raise ValueError("Out-of-bounds ELF string table offset")
    end = table.find(b"\0", offset)
    if end < 0:
        raise ValueError("Unterminated ELF string table entry")
    return table[offset:end].decode("ascii", errors="strict")


def _parse_sections(data) -> list[_Section]:
    _span(data, 0, 64)
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data, 0)
    if header[0][:7] != b"\x7fELF\x02\x01\x01" or header[2] != 62:
        raise ValueError("Patcher requires little-endian ELF64 x86-64")
    shoff, shentsize, shnum, shstrndx = header[6], header[11], header[12], header[13]
    if shentsize != 64 or not 0 < shnum <= MAX_SECTIONS or shstrndx >= shnum:
        raise ValueError("Unsupported or missing ELF section-header table")
    _span(data, shoff, shentsize * shnum)
    raw = []
    for index in range(shnum):
        name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + index * shentsize
        )
        raw.append((index, name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))
    shstr_meta = raw[shstrndx]
    _span(data, shstr_meta[5], shstr_meta[6])
    shstr = bytes(data[shstr_meta[5]:shstr_meta[5] + shstr_meta[6]])
    sections: list[_Section] = []
    for index, name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw:
        name = _cstr(shstr, name_off)
        sections.append(_Section(index, name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize))
    return sections


def locate(data) -> RustStatePatch:
    sections = _parse_sections(data)
    symtabs = [section for section in sections if section.sh_type == SHT_SYMTAB]
    if len(symtabs) != 1:
        raise ValueError("Unsupported ELF64 binary: expected one .symtab section (no NODE_SEA_BLOB found)")
    symtab = symtabs[0]
    if symtab.sh_entsize != 24 or symtab.sh_size % 24 != 0:
        raise ValueError("Unsupported ELF64 .symtab entry layout")
    if not 0 <= symtab.sh_link < len(sections):
        raise ValueError("Invalid ELF64 .symtab string-table link")
    strtab_section = sections[symtab.sh_link]
    if strtab_section.sh_type != SHT_STRTAB:
        raise ValueError("ELF64 .symtab does not reference a string table")
    _span(data, symtab.sh_offset, symtab.sh_size)
    _span(data, strtab_section.sh_offset, strtab_section.sh_size)
    symdata = bytes(data[symtab.sh_offset:symtab.sh_offset + symtab.sh_size])
    strtab = bytes(data[strtab_section.sh_offset:strtab_section.sh_offset + strtab_section.sh_size])

    matches: dict[str, list[tuple[str, int, int, int]]] = {rule.name: [] for rule in RULES}
    for pos in range(0, len(symdata), 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", symdata, pos)
        if st_name == 0 or st_value == 0 or (st_info & 0xF) != STT_FUNC:
            continue
        if st_name >= len(strtab):
            continue
        end = strtab.find(b"\0", st_name)
        if end < 0:
            continue
        try:
            name = strtab[st_name:end].decode("ascii")
        except UnicodeDecodeError:
            continue
        for rule in RULES:
            if rule.pattern.fullmatch(name):
                matches[rule.name].append((name, st_shndx, st_value, st_size))

    entries: list[ByteEdit] = []
    already_patched = 0
    for rule in RULES:
        hits = matches[rule.name]
        if len(hits) != 1:
            raise ValueError(f"Expected exactly one Rust license symbol for {rule.name}, found {len(hits)}")
        symbol, shndx, vaddr, size = hits[0]
        if not 0 <= shndx < len(sections):
            raise ValueError(f"Invalid section index for symbol {symbol}")
        section = sections[shndx]
        if section.sh_type != SHT_PROGBITS or not (section.sh_flags & SHF_EXECINSTR):
            raise ValueError(f"Symbol {symbol} is not in an executable PROGBITS section")
        if size < len(rule.replacement):
            raise ValueError(f"Symbol {symbol} ({size} bytes) is smaller than patch ({len(rule.replacement)} bytes)")
        if vaddr < section.sh_addr or vaddr - section.sh_addr > section.sh_size - len(rule.replacement):
            raise ValueError(f"Symbol {symbol} virtual address is outside section {section.name}")
        file_offset = section.sh_offset + (vaddr - section.sh_addr)
        _span(data, file_offset, len(rule.replacement))
        original = bytes(data[file_offset:file_offset + len(rule.replacement)])
        if original == rule.replacement:
            already_patched += 1
        entries.append(ByteEdit(rule.name, symbol, vaddr, file_offset, original, rule.replacement, rule.description))

    if already_patched == len(RULES):
        raise ValueError("Binary is already enterprise-state patched")
    if already_patched > 0:
        raise ValueError("Binary is partially enterprise-state patched")

    entries.sort(key=lambda item: item.offset)
    for prev, curr in zip(entries, entries[1:]):
        if prev.offset + len(prev.original) > curr.offset:
            raise ValueError("Overlapping Rust license patch ranges")
    return RustStatePatch(tuple(entries))
