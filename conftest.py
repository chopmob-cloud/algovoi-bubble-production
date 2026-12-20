import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
BUBBLE_SRC = Path(
    os.environ.get("BUBBLE_SRC", "C:/algo/bubble-v091/src")
)
for path in (BUBBLE_SRC, SRC):
    value = str(path)
    if value in sys.path:
        sys.path.remove(value)
    sys.path.insert(0, value)

import sign_binding as _sb  # noqa: E402

if not Path(_sb.__file__).resolve().is_relative_to(BUBBLE_SRC.resolve()):
    raise RuntimeError(
        f"sign_binding resolved outside frozen Bubble tree: {_sb.__file__}"
    )
