# ultra64

Identify libultra library functions in N64 ROM files using signature matching.

## Installation

```bash
# Install dependencies
pnpm install

# Build (requires LIBULTRA_PATH to point to SDK collection)
export LIBULTRA_PATH="/path/to/libultra_collection"
pnpm build
```

### Prerequisites

- Node.js 18+
- pnpm
- Python 3.11+ with uv
- FlatBuffers compiler (`flatc`)

## Usage

```bash
# Identify signatures in a ROM
ultra64 identify game.z64

# Output as JSON
ultra64 identify game.z64 --format json

# Custom search range
ultra64 identify game.z64 --start 0x1000 --end 0x200000

# Override base address (if CIC auto-detection fails)
ultra64 identify game.z64 --base 0x80100400
```

### Example output (splat format)

```yaml
- [0x1000, asm, boot]              # 2.0H/libultra.a
- [0x1150, asm, osInvalICache]     # 2.0H/libultra.a
- [0x11B0, asm, osInvalDCache]     # 2.0H/libultra.a
- [0x1210, asm, osWritebackDCache] # 2.0H/libultra.a
```

## How it works

1. **Indexer** parses `.a` archives from libultra SDK versions and extracts signatures from each `.o` file
2. Signatures are deduplicated and stored in a FlatBuffers database (~10 MB)
3. **Detector** scans ROM files using a two-phase algorithm:
   - Fast opcode-only matching (masks instruction operands)
   - Precise relocation-aware byte matching

The signature database is embedded in the CLI binary.

## Building the signature database

The indexer requires a collection of libultra SDK libraries:

```
libultra_collection/
├── 2.0E/
│   ├── irix/lib/*.a
│   └── pc/lib/*.a
├── 2.0H/
│   └── pc/lib/*.a
├── ...
└── ique_v1.5/
    └── linux/lib/*.a
```

Set `LIBULTRA_PATH` and run `pnpm build` to regenerate the database.

## Project structure

```
packages/
├── cli/        # TypeScript CLI (ultra64 command)
├── indexer/    # Python signature indexer
└── schema/     # FlatBuffers schema definitions
```

## License

MIT
