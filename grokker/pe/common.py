from __future__ import annotations

import sys

import pefile

MAX_SYMBOLS = 0x10000


def emit_pe_warnings(member_name: str, pe: pefile.PE, verbose: int) -> None:
    if verbose < 2:
        return

    warnings = pe.get_warnings()
    if warnings:
        lines = [f"Warnings for {member_name}:"]
        lines.extend(f"  > {w}" for w in warnings)
        print("\n".join(lines), file=sys.stderr)
