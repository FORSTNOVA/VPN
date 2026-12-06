"""Normalize C compiler source paths in the unsigned portable service before packaging."""
import os
from pathlib import Path
import sys

source, destination = map(Path, sys.argv[1:])
data = source.read_bytes()
for root in (Path(__file__).resolve().parents[1], Path(os.environ["USERPROFILE"])):
    for path in (str(root), root.as_posix()):
        for encoding in ("utf-8", "utf-16le"):
            prefix = path.encode(encoding)
            if prefix in data:
                # Match byte lengths to preserve offsets in the unsigned PE.
                unit = len("x".encode(encoding))
                label = ("C:/build" + "_" * len(prefix))[:len(prefix) // unit]
                data = data.replace(prefix, label.encode(encoding))
destination.write_bytes(data)
