import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
BUBBLE_CORE_COMMIT = "84a9320e5d60828d1165687fbae96b261fdf3017"  # pragma: allowlist secret
BUBBLE_CORE_TAG_POINT = "84a9320e5d60828d1165687fbae96b261fdf3017"  # pragma: allowlist secret
BUBBLE_CORE_WHEEL_SHA256 = "4a8be00c7d7309dad47aa25250caa87419e78fed144e2b9d38dba6a4b3cf9d1a"  # pragma: allowlist secret
BUBBLE_CORE_SOURCE_SHA256 = "462aca49c540cec5e9a1ef9f16f2eabb93f4058ba521733ba495291a6b90dfdd"  # pragma: allowlist secret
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
