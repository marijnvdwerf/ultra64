"""Parse MIPS ELF object files and extract signatures."""

from dataclasses import dataclass, field
from typing import List
import struct
import hashlib
from io import BytesIO

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.relocation import RelocationSection


# MIPS relocation types we care about
R_MIPS_26 = 4
R_MIPS_HI16 = 5
R_MIPS_LO16 = 6
R_MIPS_GPREL16 = 7


@dataclass
class Relocation:
    """Relocation entry."""
    offset: int
    type: int  # RelocationType enum value
    symbol: str
    addend: int


@dataclass
class Symbol:
    """Symbol entry."""
    name: str
    address: int
    size: int
    type: int  # SymbolType enum value


@dataclass
class LibraryTag:
    """Records one appearance of a signature."""
    library: str
    version: str
    variant: str
    os: str
    object_name: str
    position_in_lib: int


@dataclass
class ObjectSignature:
    """Complete signature of an object file."""
    object_name: str
    text_bytes: bytes
    opcode_mask: bytes  # Rough mask for fast search
    relocations: List[Relocation] = field(default_factory=list)
    symbols: List[Symbol] = field(default_factory=list)
    tags: List[LibraryTag] = field(default_factory=list)


def mips_reloc_type_to_enum(mips_type: int) -> int:
    """Convert MIPS relocation type to our enum."""
    # Map MIPS types to our simplified enum
    if mips_type == R_MIPS_26:
        return 0  # R_MIPS_26
    elif mips_type == R_MIPS_HI16:
        return 1  # R_MIPS_HI16
    elif mips_type == R_MIPS_LO16:
        return 2  # R_MIPS_LO16
    elif mips_type == R_MIPS_GPREL16:
        return 3  # R_MIPS_GPREL16
    else:
        # For other types, we'll use NONE and not mask anything
        return -1


def mips_symbol_type_to_enum(sym_type: str) -> int:
    """Convert ELF symbol type to our enum."""
    if sym_type == 'STT_FUNC':
        return 0  # FUNC
    elif sym_type == 'STT_OBJECT':
        return 1  # OBJECT
    elif sym_type == 'STT_SECTION':
        return 2  # SECTION
    elif sym_type == 'STT_FILE':
        return 3  # FILE
    else:
        return 4  # NOTYPE


def compute_opcode_mask(text_bytes: bytes) -> bytes:
    """
    Compute rough opcode mask for fast searching.
    Masks each instruction to keep only opcode (top 6 bits).

    Args:
        text_bytes: Raw .text section bytes (big-endian MIPS instructions)

    Returns:
        Byte array with opcode-only mask
    """
    if len(text_bytes) % 4 != 0:
        raise ValueError(f"Text section size {len(text_bytes)} is not aligned to 4 bytes")

    mask = bytearray()
    for i in range(0, len(text_bytes), 4):
        # Extract 32-bit instruction (big-endian)
        instruction = struct.unpack_from('>I', text_bytes, i)[0]
        # Keep only opcode (top 6 bits)
        opcode_only = instruction & 0xFC000000
        # Pack back to big-endian
        mask.extend(struct.pack('>I', opcode_only))

    return bytes(mask)


def parse_elf_object(data: bytes, obj_name: str, library: str,
                     version: str, variant: str, os: str, position: int) -> ObjectSignature:
    """
    Parse a MIPS ELF object file and extract signature.

    Args:
        data: Raw ELF file bytes
        obj_name: Object file name (e.g., "drvrnew.o")
        library: Library name (e.g., "libultra")
        version: SDK version (e.g., "2.0H")
        variant: Library variant (e.g., "libultra.a", "libgultra_d.a")
        os: Operating system (e.g., "irix", "win", "linux")
        position: Position in archive

    Returns:
        ObjectSignature with all extracted data
    """
    elf = ELFFile(BytesIO(data))

    # Extract .text section
    text_section = elf.get_section_by_name('.text')
    if not text_section:
        # No .text section - return empty signature
        return ObjectSignature(
            object_name=obj_name,
            text_bytes=b'',
            opcode_mask=b'',
            tags=[LibraryTag(library, version, variant, os, obj_name, position)]
        )

    text_bytes = text_section.data()
    if len(text_bytes) == 0:
        # Empty .text section
        return ObjectSignature(
            object_name=obj_name,
            text_bytes=b'',
            opcode_mask=b'',
            tags=[LibraryTag(library, version, variant, os, obj_name, position)]
        )

    # Compute opcode mask
    opcode_mask = compute_opcode_mask(text_bytes)

    # Extract relocations
    relocations = []
    rel_section = elf.get_section_by_name('.rel.text')
    if rel_section and isinstance(rel_section, RelocationSection):
        # Get symbol table for relocation symbol lookups
        symtab = elf.get_section(rel_section['sh_link'])

        for reloc in rel_section.iter_relocations():
            r_offset = reloc['r_offset']
            r_type = reloc['r_info_type']
            r_sym = reloc['r_info_sym']

            # Get symbol name
            if r_sym < symtab.num_symbols():
                symbol = symtab.get_symbol(r_sym)
                sym_name = symbol.name
            else:
                sym_name = ""

            # Convert to our enum
            enum_type = mips_reloc_type_to_enum(r_type)
            if enum_type == -1:
                # Skip relocations we don't handle
                continue

            relocations.append(Relocation(
                offset=r_offset,
                type=enum_type,
                symbol=sym_name,
                addend=0  # MIPS ELF uses implicit addends
            ))

    # Extract symbols
    symbols = []
    symtab = elf.get_section_by_name('.symtab')
    if symtab and isinstance(symtab, SymbolTableSection):
        for symbol in symtab.iter_symbols():
            # Only include symbols in .text section
            if symbol['st_shndx'] == 'SHN_UNDEF' or symbol['st_shndx'] == 'SHN_ABS':
                continue

            # Get section index
            try:
                shndx = int(symbol['st_shndx'])
            except (ValueError, TypeError):
                continue

            # Check if symbol is in .text section
            if shndx < elf.num_sections():
                section = elf.get_section(shndx)
                if section.name != '.text':
                    continue
            else:
                continue

            sym_name = symbol.name
            if not sym_name:
                continue

            symbols.append(Symbol(
                name=sym_name,
                address=symbol['st_value'],
                size=symbol['st_size'],
                type=mips_symbol_type_to_enum(symbol['st_info']['type'])
            ))

    return ObjectSignature(
        object_name=obj_name,
        text_bytes=text_bytes,
        opcode_mask=opcode_mask,
        relocations=relocations,
        symbols=symbols,
        tags=[LibraryTag(library, version, variant, os, obj_name, position)]
    )
