"""Safe subprocess helper: argv only, never a shell."""
from __future__ import annotations

import subprocess
from typing import Sequence


def run(argv: Sequence[str], timeout: float = 15, input_text: str | None = None) -> tuple[int, str, str]:
    """Run argv without a shell and return (rc, stdout, stderr)."""
    try:
        cp = subprocess.run(
            list(argv), capture_output=True, text=True, timeout=timeout,
            check=False, input=input_text,
        )
        return cp.returncode, cp.stdout, cp.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)
