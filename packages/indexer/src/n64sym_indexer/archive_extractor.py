"""Extract object files from .a archives."""

from pathlib import Path
from typing import Iterator, Tuple
import arpy


def extract_objects(archive_path: Path) -> Iterator[Tuple[str, bytes]]:
    """
    Extract .o files from a .a archive.

    Args:
        archive_path: Path to .a archive file

    Yields:
        Tuple of (object_name, bytes)
    """
    with open(archive_path, 'rb') as f:
        archive = arpy.Archive(fileobj=f)
        archive.read_all_headers()

        for member_name in archive.archived_files:
            member = archive.archived_files[member_name]

            # Clean up object name (remove trailing slashes from BSD ar format)
            obj_name = member_name.decode('utf-8').rstrip('/')

            # Skip non-object files
            if not obj_name.endswith('.o'):
                continue

            # Read member data
            data = member.read()

            yield obj_name, data
