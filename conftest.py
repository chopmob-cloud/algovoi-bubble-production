import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
BUBBLE_CORE_COMMIT = "687e762ccd7999ef50aa3e79c8a0a142419d1135"  # pragma: allowlist secret
BUBBLE_CORE_TAG_POINT = "9335a736b40237807800c98b5391600cac807999"  # pragma: allowlist secret
BUBBLE_CORE_WHEEL_SHA256 = "631c892c3d20412cedce08fccda2ba92e401096e9fd2cd76c5c76873925df37b"  # pragma: allowlist secret
BUBBLE_SRC = Path(
    os.environ.get("BUBBLE_SRC", "C:/algo/algovoi-bubble/src")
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

_era_custody = (BUBBLE_SRC / "era_custody.py").read_text(encoding="utf-8")
_epoch_store = (BUBBLE_SRC / "epoch_store.py").read_text(encoding="utf-8")
if "sealing under a root-derived key was removed" not in _era_custody:
    raise RuntimeError(
        "BUBBLE_SRC is not the r12 Bubble core pin "
        f"{BUBBLE_CORE_COMMIT} (root-derived seal refusal missing)"
    )
if "def create(" not in _epoch_store:
    raise RuntimeError(
        "BUBBLE_SRC is not the r12 Bubble core pin "
        f"{BUBBLE_CORE_COMMIT} (EpochStore.create missing)"
    )
