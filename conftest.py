import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
BUBBLE_CORE_COMMIT = "687e762ccd7999ef50aa3e79c8a0a142419d1135"  # pragma: allowlist secret
BUBBLE_CORE_TAG_POINT = "9335a736b40237807800c98b5391600cac807999"  # pragma: allowlist secret
BUBBLE_CORE_WHEEL_SHA256 = "631c892c3d20412cedce08fccda2ba92e401096e9fd2cd76c5c76873925df37b"  # pragma: allowlist secret
BUBBLE_CORE_SOURCE_SHA256 = "a4aa03750acadd4369c5ee3623c490c00374dd3cbe34ddf0d8a7c0d6d300274b"  # pragma: allowlist secret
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
