"""Deduplicate object signatures."""

from dataclasses import dataclass, field
from typing import Dict, List
import hashlib

from .elf_parser import ObjectSignature, LibraryTag


@dataclass
class UniqueSignature:
    """A unique signature with all its appearances."""
    hash: str
    opcode_mask_hash: str
    signature: ObjectSignature
    tags: List[LibraryTag] = field(default_factory=list)


def compute_signature_hash(sig: ObjectSignature) -> str:
    """
    Compute hash for signature deduplication.

    Hash includes:
    - Text bytes
    - Relocation offsets and types (not symbols, as they can vary)
    - Sorted symbol names (to identify same code structure)

    Args:
        sig: ObjectSignature to hash

    Returns:
        SHA256 hash as hex string
    """
    h = hashlib.sha256()

    # Hash text bytes
    h.update(sig.text_bytes)

    # Hash relocation structure (offsets and types only)
    for reloc in sorted(sig.relocations, key=lambda r: r.offset):
        h.update(reloc.offset.to_bytes(4, 'big'))
        h.update(reloc.type.to_bytes(1, 'big'))

    # Hash symbol names (sorted for consistency)
    symbol_names = sorted(sym.name for sym in sig.symbols)
    for name in symbol_names:
        h.update(name.encode('utf-8'))

    return h.hexdigest()


def compute_opcode_mask_hash(opcode_mask: bytes) -> str:
    """
    Compute hash for opcode mask deduplication.

    Args:
        opcode_mask: Opcode mask bytes

    Returns:
        SHA256 hash as hex string
    """
    return hashlib.sha256(opcode_mask).hexdigest()


def deduplicate_signatures(signatures: List[ObjectSignature]) -> tuple[
    Dict[str, UniqueSignature],
    Dict[str, bytes]
]:
    """
    Deduplicate signatures and opcode masks.

    Args:
        signatures: List of all parsed signatures

    Returns:
        Tuple of:
        - Dict mapping signature hash to UniqueSignature
        - Dict mapping opcode mask hash to opcode mask bytes
    """
    unique_sigs: Dict[str, UniqueSignature] = {}
    unique_masks: Dict[str, bytes] = {}

    for sig in signatures:
        # Skip empty signatures
        if len(sig.text_bytes) == 0:
            continue

        # Compute hashes
        sig_hash = compute_signature_hash(sig)
        mask_hash = compute_opcode_mask_hash(sig.opcode_mask)

        # Store unique opcode mask
        if mask_hash not in unique_masks:
            unique_masks[mask_hash] = sig.opcode_mask

        # Store or merge signature
        if sig_hash in unique_sigs:
            # Duplicate - merge tags
            unique_sigs[sig_hash].tags.extend(sig.tags)
        else:
            # New unique signature
            unique_sigs[sig_hash] = UniqueSignature(
                hash=sig_hash,
                opcode_mask_hash=mask_hash,
                signature=sig,
                tags=sig.tags.copy()
            )

    return unique_sigs, unique_masks
