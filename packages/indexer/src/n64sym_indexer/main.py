"""Main entry point for n64sym indexer."""

import argparse
import json
from pathlib import Path
import sys
from typing import List, Dict, Any

from .archive_extractor import extract_objects
from .elf_parser import parse_elf_object, ObjectSignature
from .deduplicator import deduplicate_signatures
from .flatbuffer_builder import build_database


def process_libraries_from_mapping(
    mapping: List[Dict[str, Any]],
    base_path: Path,
    verbose: bool = False
) -> tuple[List[ObjectSignature], List[str]]:
    """
    Process libraries according to mapping file.

    Args:
        mapping: List of library metadata dicts with keys: path, library, version, variant, os
        base_path: Base directory where library files are located
        verbose: Enable verbose output

    Returns:
        Tuple of (all signatures, SDK versions found)
    """
    signatures = []
    sdk_versions = set()

    if verbose:
        print(f"Processing {len(mapping)} library files from mapping")

    for entry in mapping:
        path = entry['path']
        library = entry['library']
        version = entry['version']
        variant = entry['variant']
        os_name = entry['os']

        sdk_versions.add(version)
        archive_path = base_path / path

        if not archive_path.exists():
            print(f"Warning: Archive not found: {archive_path}", file=sys.stderr)
            continue

        if verbose:
            print(f"\nProcessing {version}/{variant} ({os_name})")

        # Extract and parse objects
        position = 0
        try:
            for obj_name, obj_data in extract_objects(archive_path):
                try:
                    sig = parse_elf_object(
                        obj_data,
                        obj_name,
                        library,
                        version,
                        variant,
                        os_name,
                        position
                    )
                    signatures.append(sig)
                    position += 1

                    if verbose and len(sig.text_bytes) > 0:
                        print(f"  [{position:3d}] {obj_name:30s} "
                              f"{len(sig.text_bytes):6d} bytes, "
                              f"{len(sig.symbols):2d} symbols")

                except Exception as e:
                    print(f"Error parsing {obj_name}: {e}", file=sys.stderr)
                    continue
        except Exception as e:
            print(f"Error reading archive {archive_path}: {e}", file=sys.stderr)
            continue

    return signatures, sorted(sdk_versions)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Index N64 library files and create signature database"
    )
    parser.add_argument(
        "--mapping",
        type=Path,
        required=True,
        help="JSON file with library mappings (see libraries.json)"
    )
    parser.add_argument(
        "--base-path",
        type=Path,
        required=True,
        help="Base directory where library files are located"
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Output .fb file"
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable verbose output"
    )

    args = parser.parse_args()

    # Validate inputs
    if not args.mapping.exists():
        print(f"Error: Mapping file does not exist: {args.mapping}", file=sys.stderr)
        sys.exit(1)

    if not args.base_path.exists():
        print(f"Error: Base path does not exist: {args.base_path}", file=sys.stderr)
        sys.exit(1)

    print("=== N64 Library Signature Indexer ===\n")

    # Load mapping
    print(f"Loading mapping from {args.mapping}...")
    with open(args.mapping, 'r') as f:
        mapping = json.load(f)

    # Process libraries
    print(f"Processing libraries from {args.base_path}...")
    signatures, sdk_versions = process_libraries_from_mapping(
        mapping,
        args.base_path,
        args.verbose
    )

    print(f"\n=== Parsing Complete ===")
    print(f"Total objects parsed: {len(signatures)}")
    print(f"SDK versions found: {', '.join(sdk_versions)}")

    # Deduplicate
    print(f"\n=== Deduplicating Signatures ===")
    unique_sigs, unique_masks = deduplicate_signatures(signatures)

    print(f"Unique signatures: {len(unique_sigs)}")
    print(f"Unique opcode masks: {len(unique_masks)}")
    print(f"Duplicates found: {len(signatures) - len(unique_sigs)}")

    # Build database
    print(f"\n=== Building FlatBuffers Database ===")
    db_bytes = build_database(unique_sigs, unique_masks, sdk_versions)

    # Write output
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(db_bytes)

    print(f"Database written to: {args.output}")
    print(f"File size: {len(db_bytes):,} bytes ({len(db_bytes) / 1024 / 1024:.2f} MB)")
    print(f"\n=== Indexing Complete ===")


if __name__ == "__main__":
    main()
