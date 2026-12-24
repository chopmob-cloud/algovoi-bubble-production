import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
BUBBLE_CORE_COMMIT = "da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530"  # pragma: allowlist secret
BUBBLE_CORE_TAG_POINT = "c6ee5bac64cd466317650e0c80614005a11085db"  # pragma: allowlist secret
BUBBLE_CORE_WHEEL_SHA256 = "c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147"  # pragma: allowlist secret
BUBBLE_CORE_SOURCE_SHA256 = "b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc"  # pragma: allowlist secret
BUBBLE_SRC_ENV = os.environ.get("BUBBLE_SRC", "")
if not BUBBLE_SRC_ENV:
    raise RuntimeError(
        "BUBBLE_SRC must point to the pinned r12 Bubble core source directory"
    )
BUBBLE_SRC = Path(BUBBLE_SRC_ENV)
import hashlib as _hashlib  # noqa: E402


def _core_source_digest(root: Path) -> str:
    digest = _hashlib.sha256()
    paths = [
        path
        for path in root.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
    ]
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        rel = path.relative_to(root).as_posix()
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()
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

if _core_source_digest(BUBBLE_SRC) != BUBBLE_CORE_SOURCE_SHA256:
    raise RuntimeError(
        "BUBBLE_SRC source digest does not match the pinned r12 Bubble core "
        f"{BUBBLE_CORE_COMMIT} (tag point {BUBBLE_CORE_TAG_POINT})"
    )
