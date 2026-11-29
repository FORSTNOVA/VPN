"""Normalize C compiler source paths in the unsigned portable service before packaging."""
import os
from pathlib import Path
import sys

source, destination = map(Path, sys.argv[1:])
profile = Path(os.environ["USERPROFILE"])
data = source.read_bytes()
for path in (str(profile), profile.as_posix()):
    for encoding in ("utf-8", "utf-16le"):
        prefix = path.encode(encoding)
        if prefix in data:
            # Preserve PE offsets and the terminating separator of each path.
            name_size = len(profile.name.encode(encoding)) // len("x".encode(encoding))
            label = ("build" + "_" * name_size)[:name_size]
            replacement = (path[:-len(profile.name)] + label).encode(encoding)
            assert len(replacement) == len(prefix)
            data = data.replace(prefix, replacement)
destination.write_bytes(data)
