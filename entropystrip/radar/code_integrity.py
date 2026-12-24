"""
Executable code integrity and byte-substitution (single-byte XOR) radar.

Shannon entropy, modal dilution, and byte-level Chi-Square tests are invariant
under any bijection on byte values such as single-byte XOR. This module inspects
native executable sections via instruction decodability (when Capstone is
available) and zero/modal byte profiles (pure-Python fallback) to detect
XOR-obfuscated or non-decodable code sections.
"""

from typing import Any, Dict, List, Optional, Tuple
import pefile

from .entropy import calculate_entropy, sample_large_buffer

try:
    import capstone
    HAS_CAPSTONE = True
except ImportError:
    capstone = None
    HAS_CAPSTONE = False


KNOWN_PACKER_SECTIONS = {
    "upx0", "upx1", "upx2", ".aspack", ".mpress", "pecrypt", ".themida", ".vmp"
}

# Instructions that virtually never occur in normal compiled Win32/Win64 user-mode
# entry points; frequent appearance after disassembly strongly suggests non-code
# or byte-shifted/XOR-obfuscated bytes decoded as accidental x86 opcodes.
_SUSPICIOUS_X86_MNEMONICS = {
    "insb", "insw", "insd", "outsb", "outsw", "outsd",
    "daa", "das", "aaa", "aas", "aam", "aad", "into",
    "arpl", "lds", "les", "lfs", "lgs", "lss", "retf",
    "iretd", "iretq", "hlt", "in", "out", "icebp", "salc",
}

_MACHINE_I386 = pefile.MACHINE_TYPE.get("IMAGE_FILE_MACHINE_I386", 0x014C)
_MACHINE_AMD64 = pefile.MACHINE_TYPE.get("IMAGE_FILE_MACHINE_AMD64", 0x8664)
_MACHINE_ARM64 = pefile.MACHINE_TYPE.get("IMAGE_FILE_MACHINE_ARM64", 0xAA64)


def _create_disassembler(pe: pefile.PE) -> Tuple[Optional[Any], bool]:
    """Creates a Capstone disassembler for the PE machine type, or (None, is_x86)."""
    if not HAS_CAPSTONE:
        return None, False

    machine = getattr(getattr(pe, "FILE_HEADER", None), "Machine", 0)
    opt_hdr = getattr(pe, "OPTIONAL_HEADER", None)
    magic = getattr(opt_hdr, "Magic", 0)

    if machine == _MACHINE_ARM64:
        return capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM), False
    if machine == _MACHINE_AMD64 or (machine == 0 and magic == 0x020B):
        return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), True
    if machine == _MACHINE_I386 or magic == 0x010B:
        mode = capstone.CS_MODE_64 if magic == 0x020B else capstone.CS_MODE_32
        return capstone.Cs(capstone.CS_ARCH_X86, mode), True
    return None, False


def _measure_disasm(cs: Any, code_bytes: bytes, base_rva: int, is_x86: bool) -> Tuple[float, float, int]:
    """
    Disassembles bytes linearly from base_rva.
    Returns (coverage_ratio, bad_mnemonic_ratio, instruction_count).
    """
    if not code_bytes:
        return 0.0, 0.0, 0
    instructions = list(cs.disasm(code_bytes, base_rva))
    if not instructions:
        return 0.0, 0.0, 0
    decoded_bytes = sum(ins.size for ins in instructions)
    coverage = decoded_bytes / float(len(code_bytes))
    bad_count = (
        sum(1 for ins in instructions if ins.mnemonic in _SUSPICIOUS_X86_MNEMONICS)
        if is_x86
        else 0
    )
    bad_ratio = bad_count / float(len(instructions))
    return coverage, bad_ratio, len(instructions)


def _extract_code_slices(pe: pefile.PE, section: Any, raw_data: bytes) -> List[Tuple[int, bytes]]:
    """
    Extracts known-instruction-aligned entry slices inside an executable section:
    1. AddressOfEntryPoint if contained in this section.
    2. Up to 3 non-forwarded export RVAs contained in this section.
    """
    slices: List[Tuple[int, bytes]] = []
    sec_va = getattr(section, "VirtualAddress", 0)
    raw_sz = getattr(section, "SizeOfRawData", 0)
    v_sz = getattr(section, "Misc_VirtualSize", 0)
    sec_span = min(raw_sz, v_sz) if (raw_sz and v_sz) else (raw_sz or v_sz)

    def read_rva_slice(rva: int, max_len: int = 512) -> bytes:
        rel = rva - sec_va
        if rel < 0:
            return b""
        avail = max(0, sec_span - rel) if sec_span else max_len
        want = min(max_len, avail)
        if want < 32:
            return b""
        try:
            chunk = pe.get_data(rva, want)
            if chunk:
                return chunk[:want]
        except Exception:
            pass
        if raw_data and len(raw_data) >= raw_sz and rel < len(raw_data):
            return raw_data[rel : rel + want]
        return b""

    opt_hdr = getattr(pe, "OPTIONAL_HEADER", None)
    ep_rva = getattr(opt_hdr, "AddressOfEntryPoint", 0) if opt_hdr else 0
    if ep_rva and section.contains_rva(ep_rva):
        ep_slice = read_rva_slice(ep_rva, 512)
        if len(ep_slice) >= 32:
            slices.append((ep_rva, ep_slice))
            return slices

    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
        symbols = getattr(pe.DIRECTORY_ENTRY_EXPORT, "symbols", []) or []
        for sym in symbols:
            if getattr(sym, "forwarder", None):
                continue
            rva = getattr(sym, "address", 0)
            if rva and section.contains_rva(rva):
                exp_slice = read_rva_slice(rva, 256)
                if len(exp_slice) >= 32:
                    slices.append((rva, exp_slice))
                    if len(slices) >= 3:
                        break

    return slices


def _recover_single_byte_xor(
    cs: Any,
    is_x86: bool,
    target_rva: int,
    target_slice: bytes,
    byte_counts: List[int],
    total_bytes: int,
) -> Optional[Tuple[int, float, float, float]]:
    """
    Tests candidate single-byte XOR keys (1..255) on a 256-byte window to check
    whether a single-byte XOR transform restores clean machine-code decoding.
    Returns (key, recovered_cov, recovered_bad_ratio, restored_zero_ratio) or None.
    """
    probe = target_slice[:256]
    if len(probe) < 32:
        return None

    best_candidate: Optional[Tuple[int, float, float, float]] = None
    best_rank = -1e9

    for key in range(1, 256):
        decoded = bytes(b ^ key for b in probe)
        cov, bad_ratio, ins_count = _measure_disasm(cs, decoded, target_rva, is_x86)
        if cov < 0.90 or ins_count < 4 or bad_ratio > 0.03:
            continue

        restored_zero_ratio = byte_counts[key] / float(total_bytes) if total_bytes > 0 else 0.0
        rank = (cov * 100.0) + (restored_zero_ratio * 50.0) - (bad_ratio * 200.0)
        if rank > best_rank:
            best_rank = rank
            best_candidate = (key, cov, bad_ratio, restored_zero_ratio)

    return best_candidate


def analyze_executable_code_integrity(
    pe: pefile.PE,
    section: Any,
    raw_data: bytes,
    is_dotnet: bool = False,
    section_name: str = "",
    section_entropy: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Evaluates native executable sections for single-byte XOR obfuscation and
    non-decodable machine code that bypasses byte-frequency entropy metrics.
    """
    skipped = {
        "checked": False,
        "status": "OK",
        "is_suspicious": False,
        "xor_key": None,
        "orig_coverage": None,
        "recovered_coverage": None,
        "anomaly": None,
        "penalty": 0,
        "method": "skipped",
    }

    is_exec = bool(getattr(section, "Characteristics", 0) & 0x20000000)
    if not is_exec or is_dotnet or not raw_data or len(raw_data) < 256:
        return skipped

    norm_name = section_name.lower().strip()
    if norm_name in KNOWN_PACKER_SECTIONS:
        return skipped

    ent = section_entropy if section_entropy is not None else calculate_entropy(raw_data)
    if ent > 7.2:
        return skipped

    buf = sample_large_buffer(raw_data)
    n = len(buf)
    counts = [0] * 256
    for b in buf:
        counts[b] += 1

    mode_byte = max(range(256), key=lambda b: counts[b])
    mode_ratio = counts[mode_byte] / float(n)
    zero_ratio = counts[0] / float(n)

    # Ignore pure code-padding sections (e.g., Windows fothk 0xCC padding or NOP stubs)
    if mode_byte in (0x00, 0x90, 0xCC) and mode_ratio >= 0.85:
        return skipped

    pure_python_xor_suspect = (
        n >= 512
        and zero_ratio < 0.02
        and mode_ratio >= 0.08
        and mode_byte not in (0x00, 0x90, 0xCC, 0xFF)
    )

    cs, is_x86 = _create_disassembler(pe)
    slices = _extract_code_slices(pe, section, raw_data) if cs is not None else []

    if cs is not None and slices:
        # Evaluate the strongest-decoding entry point / export slice in this section
        evaluated = []
        for rva, code_slice in slices:
            cov, bad_ratio, ins_count = _measure_disasm(cs, code_slice, rva, is_x86)
            evaluated.append((cov, bad_ratio, ins_count, rva, code_slice))
        evaluated.sort(key=lambda item: (item[0] - item[1], item[0]), reverse=True)
        orig_cov, orig_bad_ratio, ins_count, best_rva, best_slice = evaluated[0]

        has_bad_opcodes = ins_count >= 8 and orig_bad_ratio >= 0.10
        needs_xor_check = (orig_cov < 0.85) or has_bad_opcodes or pure_python_xor_suspect

        if needs_xor_check:
            recovered = _recover_single_byte_xor(cs, is_x86, best_rva, best_slice, counts, n)
            if recovered is not None:
                key, rec_cov, rec_bad, rec_zero_ratio = recovered
                cov_gain = rec_cov - orig_cov
                bad_drop = orig_bad_ratio - rec_bad
                zero_shifted = zero_ratio < 0.02 and rec_zero_ratio >= 0.05
                if cov_gain >= 0.25 or (has_bad_opcodes and bad_drop >= 0.08) or zero_shifted:
                    return {
                        "checked": True,
                        "status": "OBFUSCATED",
                        "is_suspicious": True,
                        "xor_key": key,
                        "orig_coverage": round(orig_cov, 4),
                        "recovered_coverage": round(rec_cov, 4),
                        "anomaly": (
                            f"Section '{section_name}': Single-byte XOR obfuscation detected (key 0x{key:02X})! "
                            f"Code decodability collapsed ({orig_cov * 100:.1f}% vs {rec_cov * 100:.1f}% after XOR 0x{key:02X}) "
                            f"despite normal entropy ({ent:.2f})."
                        ),
                        "penalty": 40,
                        "method": "capstone",
                    }

        if len(best_slice) >= 64 and orig_cov < 0.50:
            return {
                "checked": True,
                "status": "SUSP",
                "is_suspicious": True,
                "xor_key": None,
                "orig_coverage": round(orig_cov, 4),
                "recovered_coverage": None,
                "anomaly": (
                    f"Section '{section_name}': Executable code failed linear disassembly at entry RVA "
                    f"({orig_cov * 100:.1f}% decodable over {len(best_slice)} bytes) despite normal entropy ({ent:.2f}); "
                    f"possible custom encoding, multi-byte XOR, or code corruption."
                ),
                "penalty": 25,
                "method": "capstone",
            }

        if not pure_python_xor_suspect:
            return {
                "checked": True,
                "status": "OK",
                "is_suspicious": False,
                "xor_key": None,
                "orig_coverage": round(orig_cov, 4),
                "recovered_coverage": None,
                "anomaly": None,
                "penalty": 0,
                "method": "capstone",
            }

    # Pure-Python fallback (when Capstone is absent, or section has no mapped EP/export RVA)
    if pure_python_xor_suspect:
        if cs is not None and not slices and len(raw_data) >= 256:
            # Verify whether XORing raw_data[:256] with mode_byte produces clean code
            probe = raw_data[:256]
            sec_va = getattr(section, "VirtualAddress", 0)
            orig_cov, orig_bad, _ = _measure_disasm(cs, probe, sec_va, is_x86)
            dec_cov, dec_bad, dec_ins = _measure_disasm(
                cs, bytes(b ^ mode_byte for b in probe), sec_va, is_x86
            )
            if dec_cov >= 0.90 and dec_ins >= 4 and dec_bad <= 0.03 and (dec_cov - orig_cov >= 0.25 or orig_bad >= 0.10):
                return {
                    "checked": True,
                    "status": "OBFUSCATED",
                    "is_suspicious": True,
                    "xor_key": mode_byte,
                    "orig_coverage": round(orig_cov, 4),
                    "recovered_coverage": round(dec_cov, 4),
                    "anomaly": (
                        f"Section '{section_name}': Single-byte XOR obfuscation detected (key 0x{mode_byte:02X})! "
                        f"Code decodability restored from {orig_cov * 100:.1f}% to {dec_cov * 100:.1f}% "
                        f"despite normal entropy ({ent:.2f})."
                    ),
                    "penalty": 40,
                    "method": "capstone_section",
                }

        return {
            "checked": True,
            "status": "OBFUSCATED",
            "is_suspicious": True,
            "xor_key": None,
            "orig_coverage": None,
            "recovered_coverage": None,
            "anomaly": (
                f"Section '{section_name}': Suspected byte-substitution / single-byte XOR obfuscation "
                f"(candidate key 0x{mode_byte:02X}, {mode_ratio * 100:.1f}% modal vs {zero_ratio * 100:.1f}% null bytes) "
                f"masking executable code at normal entropy ({ent:.2f})."
            ),
            "penalty": 35,
            "method": "pure_python",
        }

    return skipped
