"""Build FlatBuffers database from deduplicated signatures."""

from typing import Dict, List
import flatbuffers

from .deduplicator import UniqueSignature
from N64Signatures import (
    SignatureDatabase,
    ObjectSignature as FBObjectSignature,
    Relocation as FBRelocation,
    Symbol as FBSymbol,
    LibraryTag as FBLibraryTag,
    OpcodeMask as FBOpcodeMask,
)


def build_database(
    unique_sigs: Dict[str, UniqueSignature],
    unique_masks: Dict[str, bytes],
    sdk_versions: List[str]
) -> bytes:
    """
    Build FlatBuffers database from deduplicated signatures.

    Args:
        unique_sigs: Dict of unique signatures
        unique_masks: Dict of unique opcode masks
        sdk_versions: List of all SDK versions

    Returns:
        Serialized FlatBuffers bytes
    """
    builder = flatbuffers.Builder(1024 * 1024)  # 1MB initial size

    # Build opcode masks table
    mask_hash_to_index: Dict[str, int] = {}
    fb_opcode_masks = []

    for idx, (mask_hash, mask_bytes) in enumerate(unique_masks.items()):
        mask_hash_to_index[mask_hash] = idx

        # Create mask vector BEFORE starting table
        mask_vec = builder.CreateByteVector(mask_bytes)

        # Build mask table
        FBOpcodeMask.Start(builder)
        FBOpcodeMask.AddMask(builder, mask_vec)
        fb_opcode_masks.append(FBOpcodeMask.End(builder))

    # Build SDK versions list
    fb_sdk_versions = [builder.CreateString(v) for v in sdk_versions]

    # Build signatures
    fb_signatures = []

    for unique_sig in unique_sigs.values():
        sig = unique_sig.signature

        # Build relocations
        fb_relocations = []
        for reloc in sig.relocations:
            # Create strings BEFORE starting table
            sym_str = builder.CreateString(reloc.symbol)

            FBRelocation.Start(builder)
            FBRelocation.AddOffset(builder, reloc.offset)
            FBRelocation.AddType(builder, reloc.type)
            FBRelocation.AddSymbol(builder, sym_str)
            FBRelocation.AddAddend(builder, reloc.addend)
            fb_relocations.append(FBRelocation.End(builder))

        # Build symbols
        fb_symbols = []
        for sym in sig.symbols:
            # Create strings BEFORE starting table
            name_str = builder.CreateString(sym.name)

            FBSymbol.Start(builder)
            FBSymbol.AddName(builder, name_str)
            FBSymbol.AddAddress(builder, sym.address)
            FBSymbol.AddSize(builder, sym.size)
            FBSymbol.AddType(builder, sym.type)
            fb_symbols.append(FBSymbol.End(builder))

        # Build tags
        fb_tags = []
        for tag in unique_sig.tags:
            # Create strings BEFORE starting table
            library_str = builder.CreateString(tag.library)
            version_str = builder.CreateString(tag.version)
            variant_str = builder.CreateString(tag.variant)
            os_str = builder.CreateString(tag.os)
            obj_str = builder.CreateString(tag.object_name)

            FBLibraryTag.Start(builder)
            FBLibraryTag.AddLibrary(builder, library_str)
            FBLibraryTag.AddVersion(builder, version_str)
            FBLibraryTag.AddVariant(builder, variant_str)
            FBLibraryTag.AddOs(builder, os_str)
            FBLibraryTag.AddObjectName(builder, obj_str)
            FBLibraryTag.AddPositionInLib(builder, tag.position_in_lib)
            fb_tags.append(FBLibraryTag.End(builder))

        # Build vectors
        FBObjectSignature.StartRelocationsVector(builder, len(fb_relocations))
        for reloc in reversed(fb_relocations):
            builder.PrependUOffsetTRelative(reloc)
        relocations_vec = builder.EndVector()

        FBObjectSignature.StartSymbolsVector(builder, len(fb_symbols))
        for sym in reversed(fb_symbols):
            builder.PrependUOffsetTRelative(sym)
        symbols_vec = builder.EndVector()

        FBObjectSignature.StartTagsVector(builder, len(fb_tags))
        for tag in reversed(fb_tags):
            builder.PrependUOffsetTRelative(tag)
        tags_vec = builder.EndVector()

        # Build signature
        hash_str = builder.CreateString(unique_sig.hash)
        text_vec = builder.CreateByteVector(sig.text_bytes)

        FBObjectSignature.Start(builder)
        FBObjectSignature.AddHash(builder, hash_str)
        FBObjectSignature.AddTextBytes(builder, text_vec)
        FBObjectSignature.AddOpcodeMaskIndex(
            builder,
            mask_hash_to_index[unique_sig.opcode_mask_hash]
        )
        FBObjectSignature.AddRelocations(builder, relocations_vec)
        FBObjectSignature.AddSymbols(builder, symbols_vec)
        FBObjectSignature.AddTags(builder, tags_vec)
        fb_signatures.append(FBObjectSignature.End(builder))

    # Build root table
    SignatureDatabase.StartSignaturesVector(builder, len(fb_signatures))
    for sig in reversed(fb_signatures):
        builder.PrependUOffsetTRelative(sig)
    signatures_vec = builder.EndVector()

    SignatureDatabase.StartOpcodeMasksVector(builder, len(fb_opcode_masks))
    for mask in reversed(fb_opcode_masks):
        builder.PrependUOffsetTRelative(mask)
    opcode_masks_vec = builder.EndVector()

    SignatureDatabase.StartSdkVersionsVector(builder, len(fb_sdk_versions))
    for version in reversed(fb_sdk_versions):
        builder.PrependUOffsetTRelative(version)
    sdk_versions_vec = builder.EndVector()

    SignatureDatabase.Start(builder)
    SignatureDatabase.AddSignatures(builder, signatures_vec)
    SignatureDatabase.AddOpcodeMasks(builder, opcode_masks_vec)
    SignatureDatabase.AddSdkVersions(builder, sdk_versions_vec)
    db = SignatureDatabase.End(builder)

    builder.Finish(db)

    return bytes(builder.Output())
