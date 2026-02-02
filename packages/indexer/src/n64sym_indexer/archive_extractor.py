"""Extract object files from .a archives."""

from pathlib import Path
from typing import Iterator, Tuple

AR_MAGIC = b'!<arch>\n'
HEADER_SIZE = 60


def extract_objects(archive_path: Path) -> Iterator[Tuple[str, bytes]]:
    """
    Extract .o files from a .a archive by parsing the ar format directly.

    Args:
        archive_path: Path to .a archive file

    Yields:
        Tuple of (object_name, bytes)
    """
    with open(archive_path, 'rb') as f:
        # Verify magic
        magic = f.read(8)
        if magic != AR_MAGIC:
            raise RuntimeError(f"Not an ar archive: {archive_path}")

        extended_names = b''

        while True:
            # Read 60-byte header
            header = f.read(HEADER_SIZE)
            if len(header) < HEADER_SIZE:
                break

            # Parse header fields
            name_field = header[0:16].rstrip(b' ')
            size = int(header[48:58].strip())

            # Read member data
            data = f.read(size)

            # Align to 2-byte boundary
            if size % 2 == 1:
                f.read(1)

            # Handle extended name table (GNU format)
            if name_field == b'//':
                extended_names = data
                continue

            # Skip symbol table
            if name_field in (b'/', b'__.SYMDEF', b'__.SYMDEF SORTED'):
                continue

            # Resolve name
            if name_field.startswith(b'/'):
                # GNU extended name: /offset
                offset = int(name_field[1:])
                end = extended_names.index(b'/', offset)
                name = extended_names[offset:end].decode('utf-8')
            else:
                # BSD format: name may have trailing /
                name = name_field.rstrip(b'/').decode('utf-8')

            if name.endswith('.o'):
                yield name, data
