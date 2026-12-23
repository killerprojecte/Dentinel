"""Symbol-verified local-state recipe for Sentinel 2.x native Rust ELF64 binaries.

Locates exact license gatekeeper functions through the ELF64 symbol table
(.symtab/.strtab) and applies in-place byte edits while preserving binary size,
section layout, and vendor cryptographic verification.

The v2 recipe only neutralised the runtime checks (entitlements, limits, API
serving, backend allow-list, standby, background refresh) but left the license
status endpoints and UI reporting the unlicensed ``baseline`` state. This
recipe additionally:
  * replaces the status JSON builder with a bounded stub that parses a static
    top-tier licence document through the existing serde_json parser;
  * makes the per-user licence summary report ``valid`` and a licensee name;
  * reports ``valid`` from the snapshot status helper used by doctor/metrics;
  * suppresses the internal "no licence installed / baseline" state log line.
All instruction sites are matched inside symbol-verified function bodies.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass

RECIPE = "dentinel-enterprise-state-v3"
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
BACKEND_FEATURES = (
    "exotdb.backend.sqlite",
    "exotdb.backend.postgres",
    "exotdb.backend.mysql",
    "exotdb.backend.mssql",
    "exotdb.backend.oracle",
    "exotdb.backend.mariadb",
)
ALL_FEATURES = BACKEND_FEATURES + FEATURES
LIMITS = (
    "accounts",
    "api_keys",
    "security_groups",
    "users",
)
LICENSEE = "Dentinel Enterprise"
LICENSE_ID = "lic_dentinel_enterprise"
PLAN = "enterprise"

SUMMARY_BRANCH_LENGTH = 9
SUMMARY_STATUS_LENGTH = 7
SUMMARY_STATUS_REPLACEMENT = bytes.fromhex("b9010000009090")  # mov ecx, 1; nop; nop
SUMMARY_IDENTITY_WINDOW = 64
# `lea r12..r15, [rip+disp32]` ModRM bytes used for the summary status table base.
_SUMMARY_TABLE_MODRMS = (0x25, 0x2D, 0x35, 0x3D)
EXTRA_EDIT_COUNT = 6

STATUS_JSON = json.dumps(
    {
        "phase": "ready",
        "status": "active",
        "source": "licensed",
        "deployment_id": "dep_dentinel_local",
        "pinned": None,
        "license": {
            "id": LICENSE_ID,
            "licensee": {"name": LICENSEE, "id": "dentinel-local"},
            "plan": PLAN,
            "environment": "production",
            "not_before": 1700000000,
            "not_after": 4102444800,
            "issued_at": 1700000000,
            "refresh_before": 4070908800,
            "bound": True,
        },
        "pending": None,
        "entitlements": {
            "features": list(ALL_FEATURES),
            "limits": {name: "unlimited" for name in LIMITS},
        },
        "instances": {"limit": "unlimited", "used": None, "state": "disabled", "slots": []},
        "refresh": {
            "online": False,
            "last_success": None,
            "last_error": None,
            "failing_since": None,
            "next_at": None,
        },
    },
    separators=(",", ":"),
).encode("ascii")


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

STATUS_JSON_PATTERN = re.compile(
    r"_RNvMs\d+_Cs[A-Za-z0-9]+_22exotdb_license_runtimeNtB\d+_14LicenseRuntime11status_json\Z"
)
STATUS_STR_PATTERN = re.compile(
    r"_RNvMs\d+_Cs[A-Za-z0-9]+_22exotdb_license_runtimeNtB\d+_15LicenseSnapshot10status_str\Z"
)
SUMMARY_HANDLER_PATTERN = re.compile(
    r"_RNCNvXs\d*_NtCs[A-Za-z0-9]+_4axum7handlerNvNtNtCs[A-Za-z0-9]+_15altcha_sentinel7license3api7summary"
    r".*E4call0(?:B[A-Za-z0-9_]+)?(?:\.llvm\.\d+)?\Z"
)
LOG_STATE_LINE_PATTERN = re.compile(
    r"_RNvMs\d+_Cs[A-Za-z0-9]+_22exotdb_license_runtimeNtB\d+_14LicenseRuntime14log_state_line\Z"
)
FROM_STR_PATTERN = re.compile(
    r"_RINvNtCs[A-Za-z0-9]+_10serde_json2de8from_strNtNtB\d+_5value5ValueECs[A-Za-z0-9]+_15altcha_sentinel\Z"
)
TO_OWNED_PATTERN = re.compile(
    r"_RNvXs\d*_NtCs[A-Za-z0-9]+_5alloc3streNtNtB\d+_6borrow7ToOwned8to_owned\Z"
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
class _Symbol:
    name: str
    info: int
    shndx: int
    value: int
    size: int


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
            "discovered_features": list(ALL_FEATURES),
            "discovered_limits": list(LIMITS),
            "local_state": {
                "id": "dentinel-local",
                "plan": PLAN,
                "support": PLAN,
                "status": "active",
                "source": "licensed",
                "license_id": LICENSE_ID,
                "licensee": LICENSEE,
                "features": {name: True for name in ALL_FEATURES},
                "limits": {name: -1 for name in LIMITS},
                "trial": False,
                "vendor_signed": False,
            },
            "license_presentation": "licensed-enterprise",
            "baseline_state_log_suppressed": True,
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


def _parse_symbols(data, sections: list[_Section]) -> list[_Symbol]:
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
    symbols: list[_Symbol] = []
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
        symbols.append(_Symbol(name, st_info, st_shndx, st_value, st_size))
    return symbols


def _executable_offset(symbol: _Symbol, sections: list[_Section], label: str) -> int:
    if not 0 <= symbol.shndx < len(sections):
        raise ValueError(f"Invalid section index for {label} symbol {symbol.name}")
    section = sections[symbol.shndx]
    if section.sh_type != SHT_PROGBITS or not (section.sh_flags & SHF_EXECINSTR):
        raise ValueError(f"Symbol {symbol.name} is not in an executable PROGBITS section")
    if symbol.value < section.sh_addr or symbol.value - section.sh_addr > section.sh_size - max(symbol.size, 1):
        raise ValueError(f"Symbol {symbol.name} virtual address is outside section {section.name}")
    return section.sh_offset + (symbol.value - section.sh_addr)


def _match_symbol(symbols: list[_Symbol], pattern: re.Pattern[str], label: str, *, multiple: bool = False) -> _Symbol:
    hits = [symbol for symbol in symbols if pattern.fullmatch(symbol.name)]
    if not hits:
        raise ValueError(f"Expected exactly one Rust license symbol for {label}, found 0")
    distinct: dict[int, _Symbol] = {}
    for symbol in hits:
        distinct.setdefault(symbol.value, symbol)
    if len(distinct) != 1 and not multiple:
        raise ValueError(f"Expected exactly one Rust license symbol for {label}, found {len(distinct)}")
    return min(distinct.values(), key=lambda item: item.value)


def _status_json_cave(from_str_va: int, status_json_va: int) -> tuple[bytes, int, int]:
    """Build the Value-returning stub, embedded status JSON and helper strings.

    Returns (cave bytes, absolute-VA offset of ``valid``, absolute-VA offset of
    the licensee name).
    """
    cave = bytearray()
    cave += b"\x53"                                    # push rbx
    cave += bytes.fromhex("4883ec20")                  # sub rsp, 0x20
    cave += bytes.fromhex("4889fb")                    # mov rbx, rdi (out Value*)
    cave += bytes.fromhex("488d35") + struct.pack("<i", 0)   # lea rsi, [rip+json]
    cave += bytes.fromhex("ba") + struct.pack("<I", len(STATUS_JSON))
    cave += bytes.fromhex("e8") + struct.pack("<i", 0)       # call from_str<Value>
    cave += bytes.fromhex("803bff")                    # cmp byte [rbx], 0xff (Result::Err niche)
    cave += bytes.fromhex("7503")                      # jne +3
    cave += bytes.fromhex("c60300")                    # mov byte [rbx], 0 (Value::Null fallback)
    cave += bytes.fromhex("4883c420")                  # add rsp, 0x20
    cave += bytes([0x5b, 0xc3])                        # pop rbx; ret
    if len(cave) != 39:
        raise ValueError("Internal error: status JSON stub layout changed")
    json_offset = len(cave)
    cave += STATUS_JSON
    valid_offset = len(cave)
    cave += b"valid"
    name_offset = len(cave)
    cave += LICENSEE.encode("ascii")
    # lea rsi at stub offset 8: next instruction is at stub offset 15.
    struct.pack_into("<i", cave, 8 + 3, json_offset - 15)
    # call at stub offset 20: next instruction is at stub offset 25.
    struct.pack_into("<i", cave, 20 + 1, from_str_va - (status_json_va + 25))
    return bytes(cave), valid_offset, name_offset


@dataclass(frozen=True)
class _SummarySites:
    branch_offset: int
    branch_original: bytes
    branch_replacement: bytes
    branch_patched: bool
    status_offset: int
    status_original: bytes
    status_replacement: bytes
    status_patched: bool
    identity_offset: int
    identity_original: bytes
    identity_replacement: bytes
    identity_patched: bool


def _build_summary_identity(
    identity_va: int,
    *,
    table_modrm: int,
    stack_disp: int,
    slot_len: int,
    valid_va: int,
    name_va: int,
    to_owned_va: int,
) -> bytes:
    name_len = len(LICENSEE)
    code = bytearray()
    code += bytes([0x4C, 0x8D, table_modrm]) + struct.pack("<i", valid_va - (identity_va + 7))
    code += bytes.fromhex("4531e4")                                     # xor r12d, r12d
    code += bytes.fromhex("488d7c24") + bytes([stack_disp])             # lea rdi, [rsp+stack_disp]
    code += bytes.fromhex("488d35") + struct.pack("<i", name_va - (identity_va + 22))
    if slot_len >= 32 or name_len > 127:
        code += bytes.fromhex("ba") + struct.pack("<I", name_len)       # mov edx, name_len (5B)
    else:
        code += bytes([0x6A, name_len, 0x5A])                           # push name_len; pop rdx (3B)
    call_end = len(code) + 5
    code += b"\xe8" + struct.pack("<i", to_owned_va - (identity_va + call_end))
    if len(code) > slot_len:
        raise ValueError(f"Summary identity stub ({len(code)} bytes) exceeds slot ({slot_len} bytes)")
    code += b"\x90" * (slot_len - len(code))
    return bytes(code)


def _match_summary_identity_original(seg: bytes) -> tuple[int, int, int] | None:
    """Return (table_modrm, stack_disp, match_len) if ``seg`` starts with the original sequence."""
    if len(seg) < 31 or seg[0:2] != b"\x4c\x8d" or seg[2] not in _SUMMARY_TABLE_MODRMS:
        return None
    table_modrm = seg[2]
    table_rm = (table_modrm >> 3) & 7
    movsxd = b"\x4d\x63\x64\x8d\x00" if table_rm == 5 else bytes([0x4D, 0x63, 0x24, 0x88 | table_rm])
    total_len = 27 + len(movsxd)
    if len(seg) < total_len:
        return None
    pos = 7
    if seg[pos:pos + len(movsxd)] != movsxd:
        return None
    pos += len(movsxd)
    if (
        seg[pos:pos + 2] != b"\x48\x05"             # add rax, imm32
        or seg[pos + 6:pos + 10] != b"\x48\x8d\x7c\x24"  # lea rdi, [rsp+disp8]
        or seg[pos + 11:pos + 14] != b"\x48\x89\xc6"     # mov rsi, rax
        or seg[pos + 14:pos + 16] != b"\xff\x15"         # call [rip+disp32]
    ):
        return None
    return table_modrm, seg[pos + 10], total_len


def _locate_summary_sites(
    body: bytes,
    base_va: int,
    *,
    valid_va: int,
    name_va: int,
    to_owned_va: int,
) -> _SummarySites:
    """Dynamically locate the three license summary sites by control-flow anchors.

    Matches:
      1. ``cmp dword ptr [rax+disp32], 2; (jne|jmp) rel8``
      2. Its branch target: ``mov rcx, [rax+disp32]`` (or patched ``mov ecx, 1; nop; nop``)
      3. Within ``SUMMARY_IDENTITY_WINDOW`` bytes after the status load:
         the table lookup + licensee ``to_owned`` call sequence (or its patched stub),
         independent of whether LLVM selected ``r12``–``r15`` as the table base register.
    """
    matches: list[_SummarySites] = []
    limit = len(body) - SUMMARY_BRANCH_LENGTH + 1
    for branch_pos in range(max(limit, 0)):
        if body[branch_pos:branch_pos + 2] != b"\x83\xb8":
            continue
        if body[branch_pos + 6] != 0x02 or body[branch_pos + 7] not in (0x75, 0xEB):
            continue
        rel8 = struct.unpack_from("<b", body, branch_pos + 8)[0]
        status_pos = branch_pos + SUMMARY_BRANCH_LENGTH + rel8
        if not (0 <= status_pos <= len(body) - SUMMARY_STATUS_LENGTH):
            continue
        status_bytes = body[status_pos:status_pos + SUMMARY_STATUS_LENGTH]
        if status_bytes == SUMMARY_STATUS_REPLACEMENT:
            status_patched = True
        elif status_bytes[:3] == b"\x48\x8b\x88":
            status_patched = False
        else:
            continue

        branch_bytes = body[branch_pos:branch_pos + SUMMARY_BRANCH_LENGTH]
        branch_patched = branch_bytes[7] == 0xEB
        branch_repl = branch_bytes[:7] + b"\xeb" + branch_bytes[8:9]

        win_start = status_pos + SUMMARY_STATUS_LENGTH
        win_end = min(len(body), win_start + SUMMARY_IDENTITY_WINDOW)
        for identity_pos in range(win_start, win_end - 31 + 1):
            window = body[identity_pos:win_end]
            identity_va = base_va + identity_pos
            orig_match = _match_summary_identity_original(window)
            if orig_match is not None:
                table_modrm, stack_disp, slot_len = orig_match
                seg = window[:slot_len]
                repl = _build_summary_identity(
                    identity_va, table_modrm=table_modrm, stack_disp=stack_disp,
                    slot_len=slot_len, valid_va=valid_va, name_va=name_va, to_owned_va=to_owned_va,
                )
                matches.append(_SummarySites(
                    branch_offset=branch_pos,
                    branch_original=branch_bytes,
                    branch_replacement=branch_repl,
                    branch_patched=branch_patched,
                    status_offset=status_pos,
                    status_original=status_bytes,
                    status_replacement=SUMMARY_STATUS_REPLACEMENT,
                    status_patched=status_patched,
                    identity_offset=identity_pos,
                    identity_original=seg,
                    identity_replacement=repl,
                    identity_patched=False,
                ))
            elif (
                window[0:2] == b"\x4c\x8d"
                and window[2] in _SUMMARY_TABLE_MODRMS
                and window[7:10] == b"\x45\x31\xe4"
                and window[10:14] == b"\x48\x8d\x7c\x24"
            ):
                table_modrm = window[2]
                stack_disp = window[14]
                slot_len = 32 if table_modrm == 0x2D else 31
                if len(window) >= slot_len:
                    seg = window[:slot_len]
                    repl = _build_summary_identity(
                        identity_va, table_modrm=table_modrm, stack_disp=stack_disp,
                        slot_len=slot_len, valid_va=valid_va, name_va=name_va, to_owned_va=to_owned_va,
                    )
                    if seg == repl:
                        matches.append(_SummarySites(
                            branch_offset=branch_pos,
                            branch_original=branch_bytes,
                            branch_replacement=branch_repl,
                            branch_patched=branch_patched,
                            status_offset=status_pos,
                            status_original=status_bytes,
                            status_replacement=SUMMARY_STATUS_REPLACEMENT,
                            status_patched=status_patched,
                            identity_offset=identity_pos,
                            identity_original=seg,
                            identity_replacement=repl,
                            identity_patched=True,
                        ))

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one license summary instruction sequence, found {len(matches)}"
        )
    return matches[0]


def locate(data) -> RustStatePatch:
    sections = _parse_sections(data)
    symbols = _parse_symbols(data, sections)
    by_rule: dict[str, list[_Symbol]] = {rule.name: [] for rule in RULES}
    for symbol in symbols:
        for rule in RULES:
            if rule.pattern.fullmatch(symbol.name):
                by_rule[rule.name].append(symbol)

    entries: list[ByteEdit] = []
    already_patched = 0

    def register(name: str, symbol: _Symbol, offset: int, expected: bytes, replacement: bytes, description: str) -> None:
        nonlocal already_patched
        if len(expected) != len(replacement):
            raise ValueError(f"Internal error: {name} patch changes byte length")
        _span(data, offset, len(expected))
        current = bytes(data[offset:offset + len(expected)])
        if current == replacement:
            already_patched += 1
        entries.append(ByteEdit(name, symbol.name, symbol.value, offset, current, replacement, description))

    for rule in RULES:
        hits = by_rule[rule.name]
        if len(hits) != 1:
            raise ValueError(f"Expected exactly one Rust license symbol for {rule.name}, found {len(hits)}")
        symbol = hits[0]
        if symbol.size < len(rule.replacement):
            raise ValueError(
                f"Symbol {symbol.name} ({symbol.size} bytes) is smaller than patch ({len(rule.replacement)} bytes)"
            )
        file_offset = _executable_offset(symbol, sections, rule.name)
        _span(data, file_offset, len(rule.replacement))
        register(rule.name, symbol, file_offset, rule.replacement, rule.replacement, rule.description)

    status_json = _match_symbol(symbols, STATUS_JSON_PATTERN, "status_json")
    status_str = _match_symbol(symbols, STATUS_STR_PATTERN, "status_str")
    summary = _match_symbol(symbols, SUMMARY_HANDLER_PATTERN, "license summary handler")
    log_state = _match_symbol(symbols, LOG_STATE_LINE_PATTERN, "log_state_line")
    from_str = _match_symbol(symbols, FROM_STR_PATTERN, "serde_json from_str<Value>")
    # Two codegen copies of <str as ToOwned>::to_owned can exist; either is fine.
    to_owned = _match_symbol(symbols, TO_OWNED_PATTERN, "str::to_owned", multiple=True)

    from_str_offset = _executable_offset(from_str, sections, "serde_json from_str")
    _span(data, from_str_offset, 1)  # validate the target lies inside the file
    to_owned_offset = _executable_offset(to_owned, sections, "str::to_owned")
    _span(data, to_owned_offset, 1)
    from_str_va = from_str.value
    to_owned_va = to_owned.value

    # --- status_json: replace the front of the function with a bounded stub + data cave ---
    sj_offset = _executable_offset(status_json, sections, "status_json")
    cave, valid_cave_offset, name_cave_offset = _status_json_cave(from_str_va, status_json.value)
    if status_json.size < len(cave):
        raise ValueError(f"status_json symbol ({status_json.size} bytes) is smaller than the status cave ({len(cave)} bytes)")
    _span(data, sj_offset, len(cave))
    current_cave = bytes(data[sj_offset:sj_offset + len(cave)])
    if current_cave == cave:
        already_patched += 1
    else:
        entries.append(ByteEdit(
            "licensed_status_json", status_json.name, status_json.value, sj_offset, current_cave, cave,
            "Return a static active enterprise licence status document parsed by serde_json",
        ))
    valid_va = status_json.value + valid_cave_offset
    name_va = status_json.value + name_cave_offset

    # --- status_str: always report the snapshot as valid (doctor / metrics) ---
    ss_offset = _executable_offset(status_str, sections, "status_str")
    ss_replacement = (
        bytes.fromhex("488d05") + struct.pack("<i", valid_va - (status_str.value + 7))
        + bytes.fromhex("ba05000000") + b"\xc3"
    )
    if status_str.size < len(ss_replacement):
        raise ValueError(
            f"status_str symbol ({status_str.size} bytes) is smaller than patch ({len(ss_replacement)} bytes)"
        )
    _span(data, ss_offset, len(ss_replacement))
    ss_current = bytes(data[ss_offset:ss_offset + len(ss_replacement)])
    if ss_current == ss_replacement:
        already_patched += 1
    else:
        entries.append(ByteEdit(
            "snapshot_status_str_valid", status_str.name, status_str.value, ss_offset, ss_current,
            ss_replacement, "Report snapshot status as valid to doctor and metrics",
        ))

    # --- summary handler: dynamically locate sites via control-flow anchors ---
    sm_offset = _executable_offset(summary, sections, "license summary handler")
    _span(data, sm_offset, summary.size)
    summary_body = bytes(data[sm_offset:sm_offset + summary.size])
    sites = _locate_summary_sites(
        summary_body, summary.value, valid_va=valid_va, name_va=name_va, to_owned_va=to_owned_va
    )
    if sites.branch_patched:
        already_patched += 1
    else:
        entries.append(ByteEdit(
            "summary_force_licensed_path", summary.name, summary.value + sites.branch_offset,
            sm_offset + sites.branch_offset, sites.branch_original, sites.branch_replacement,
            "Always take the licensed summary branch",
        ))
    if sites.status_patched:
        already_patched += 1
    else:
        entries.append(ByteEdit(
            "summary_status_valid", summary.name, summary.value + sites.status_offset,
            sm_offset + sites.status_offset, sites.status_original, sites.status_replacement,
            "Index the valid summary status entry",
        ))
    if sites.identity_patched:
        already_patched += 1
    else:
        entries.append(ByteEdit(
            "summary_licensed_identity", summary.name, summary.value + sites.identity_offset,
            sm_offset + sites.identity_offset, sites.identity_original, sites.identity_replacement,
            "Report valid status and a static licensee name without touching the snapshot object",
        ))

    # --- log_state_line: suppress internal unlicensed/baseline state logging ---
    ll_offset = _executable_offset(log_state, sections, "log_state_line")
    if log_state.size < 1:
        raise ValueError("log_state_line symbol is empty")
    _span(data, ll_offset, 1)
    ll_current = bytes(data[ll_offset:ll_offset + 1])
    ll_replacement = b"\xc3"
    if ll_current == ll_replacement:
        already_patched += 1
    else:
        entries.append(ByteEdit(
            "suppress_baseline_state_log", log_state.name, log_state.value, ll_offset, ll_current,
            ll_replacement, "Suppress the internal unlicensed/baseline state line",
        ))

    total_edits = len(RULES) + EXTRA_EDIT_COUNT
    if already_patched == total_edits:
        raise ValueError("Binary is already enterprise-state patched")
    if already_patched > 0:
        raise ValueError("Binary is partially enterprise-state patched")

    entries.sort(key=lambda item: item.offset)
    for prev, curr in zip(entries, entries[1:]):
        if prev.offset + len(prev.original) > curr.offset:
            raise ValueError("Overlapping Rust license patch ranges")
    return RustStatePatch(tuple(entries))
