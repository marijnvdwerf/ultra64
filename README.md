# N64 Library Signature Database Tool

A tool to index N64 library files and detect library code in ROMs using signature matching.

## Overview

This project consists of two main components:

1. **Indexer** (Python): Extracts signatures from `.a` archive files and builds a FlatBuffers database
2. **Detector** (TypeScript/Bun): Matches ROM files against the signature database using a two-phase algorithm

## Architecture

```
.a archives → Python Indexer → signatures.fb → TypeScript Detector → Match Results
```

The tool uses FlatBuffers for efficient binary serialization and implements a two-phase matching algorithm:
1. **Rough search**: Fast opcode-only matching (masks instruction operands)
2. **Precise check**: Relocation-aware byte matching

## Installation

### Prerequisites

- Python 3.11+ with `uv` package manager
- Bun runtime
- FlatBuffers compiler (`flatc`)

### Setup

```bash
# Install FlatBuffers compiler
brew install flatbuffers

# Generate schema code
cd schema
make all

# Install indexer dependencies
cd ../indexer
uv sync

# Install detector dependencies
cd ../detector
bun install
```

## Usage

### 1. Index Library Files

Extract signatures from a collection of N64 SDK library files:

```bash
cd indexer
uv run n64sym-indexer \
  --input "/path/to/libultra_collection/" \
  --output ../signatures.fb \
  --verbose
```

**Expected input structure:**
```
libultra_collection/
├── 2.0E/
│   └── pc/lib/*.a
├── 2.0H/
│   └── pc/lib/*.a
└── ...
```

**Output:**
- Creates `signatures.fb` (typically 5-10 MB)
- Shows deduplication stats (signatures appear in multiple SDK versions)

### 2. Detect Signatures in ROM

Match a ROM file against the signature database:

```bash
cd detector

# Table output (default)
bun run detect \
  --database ../signatures.fb \
  --rom /path/to/baserom.z64 \
  --format table

# JSON output (for scripting)
bun run detect \
  --database ../signatures.fb \
  --rom /path/to/baserom.z64 \
  --format json

# Custom search range
bun run detect \
  --database ../signatures.fb \
  --rom /path/to/baserom.z64 \
  --start 0x1000 \
  --end 0x200000 \
  --verbose
```

**Example output:**
```
Address    Object           Tags                                          Size    Symbols
---------- ---------------- --------------------------------------------- ------- -------
0x00001000 boot.o           2.0H/libultra.a, 2.0I/libultra.a             0x150   __start
0x00001150 drvrnew.o        2.0H/libultra_d.a, 2.0I/libultra_d.a         0x3C0   osInvalICache, osInvalDCache
0x00001510 bzero.o          2.0E-2.0L/libultra.a (all)                   0x40    bzero

Found 127 matches
Unique signatures: 89
Duplicates: 38
```

## Technical Details

### Signature Hash

Each signature is identified by a SHA256 hash of:
- Text section bytes
- Relocation offsets and types
- Sorted symbol names

This allows deduplication across SDK versions while preserving all appearance metadata.

### Opcode Mask Deduplication

To enable fast searching, the indexer computes a rough "opcode mask" for each signature:
- Masks each instruction to keep only the opcode (top 6 bits: `0xFC000000`)
- Deduplicates opcode masks separately from full signatures
- Signatures reference opcode masks by index

This significantly reduces database size and speeds up the first phase of matching.

### Relocation Masking

The detector handles MIPS relocations by masking instruction bits that vary:

- **R_MIPS_26** (JAL/J): Mask target address, keep only opcode
- **R_MIPS_HI16** (LUI): Mask immediate value, keep opcode + registers
- **R_MIPS_LO16** (ADDIU/ORI): Mask immediate value, keep opcode + registers
- **R_MIPS_GPREL16**: Mask GP-relative offset

This allows matching code even when absolute addresses differ.

### Library Order Preservation

The indexer preserves the position of each object within its archive (`position_in_lib`). This enables:
- Predicting likely next functions
- Identifying gaps (unused objects)
- Validating linking order

## Database Stats

From the libultra collection indexing:
- **Input**: 11,125 object files across 8 SDK versions
- **Output**: 2,800 unique signatures (75% deduplication rate)
- **Opcode masks**: 1,745 unique masks
- **File size**: ~7 MB

## Project Structure

```
n64sym/
├── schema/               # FlatBuffers schemas
│   ├── signatures.fbs
│   └── Makefile
├── indexer/              # Python indexer
│   └── src/n64sym_indexer/
│       ├── archive_extractor.py
│       ├── elf_parser.py
│       ├── deduplicator.py
│       ├── flatbuffer_builder.py
│       └── main.py
└── detector/             # TypeScript detector
    └── src/
        ├── loader.ts
        ├── matcher.ts
        └── cli.ts
```

## Future Enhancements

- [ ] Browser-based UI for interactive ROM analysis
- [ ] Export matches to splat YAML format
- [ ] Symbol graph visualization
- [ ] Multi-ROM batch processing
- [ ] Linker order prediction
- [ ] Database compression (gzip)

## License

MIT
