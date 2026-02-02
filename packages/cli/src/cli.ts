/**
 * CLI for N64 ROM signature detection.
 */

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { loadDatabase } from './loader.js';
import { matchROMv2, type Match, type MatchResults } from './matcher.js';
import { parseN64Header, romOffsetToVirtualAddress } from './n64-header.js';
import { RelocationType } from '@ultra64/schema/relocation-type';
import DATABASE from '@ultra64/indexer/signatures.fb';

function showHelp() {
  console.log(`
ultra64 - N64 ROM analysis tool

Usage:
  ultra64 <command> [options]

Commands:
  identify <rom>    Identify libultra signatures in a ROM file

Run 'ultra64 <command> --help' for more information on a command.
`);
}

function showIdentifyHelp() {
  console.log(`
Identify libultra signatures in an N64 ROM.

Usage:
  ultra64 identify <rom.z64> [options]

Arguments:
  <rom>              Path to ROM file (.z64, .n64, .v64)

Options:
  -f, --format <format>  Output format: json, splat (default: splat)
  --start <offset>       Start offset (hex, default: 0x1000)
  --end <offset>         End offset (hex, default: 0x101000 = first 1MB of code)
  --min-size <bytes>     Minimum size for certain matches (default: 32)
  --align <bytes>        Alignment boundary (hex, default: 0x10)
  --base <address>       Override base virtual address (hex, e.g. 0x80100400)
                         Required if CIC chip cannot be auto-detected
  -v, --verbose          Enable verbose output
  -h, --help             Show this help
`);
}

// Parse top-level command
const args = process.argv.slice(2);
const command = args[0];

if (!command || command === '--help' || command === '-h') {
  showHelp();
  process.exit(0);
}

if (command !== 'identify') {
  console.error(`Error: Unknown command '${command}'\n`);
  showHelp();
  process.exit(1);
}

// Parse identify subcommand
const { values, positionals } = parseArgs({
  args: args.slice(1), // Skip the 'identify' command
  options: {
    format: {
      type: 'string',
      short: 'f',
      default: 'splat',
    },
    start: {
      type: 'string',
      default: '0x1000',
    },
    end: {
      type: 'string',
      default: '0x101000',  // First 1MB of code (0x1000 + 0x100000)
    },
    'min-size': {
      type: 'string',
      default: '32',
    },
    align: {
      type: 'string',
      default: '0x10',
    },
    base: {
      type: 'string',
    },
    verbose: {
      type: 'boolean',
      short: 'v',
      default: false,
    },
    help: {
      type: 'boolean',
      short: 'h',
      default: false,
    },
  },
  allowPositionals: true,
});

if (values.help) {
  showIdentifyHelp();
  process.exit(0);
}

if (positionals.length === 0) {
  console.error('Error: ROM file path is required\n');
  showIdentifyHelp();
  process.exit(1);
}

const options = {
  rom: positionals[0],
  format: values.format as 'json' | 'splat',
  start: parseInt(values.start!, 16),
  end: parseInt(values.end!, 16),
  minSize: parseInt(values['min-size']!),
  align: parseInt(values.align!, 16),
  base: values.base ? parseInt(values.base, 16) : undefined,
  verbose: values.verbose,
};

interface AdditionalLabel {
  virtualAddress: number;
  name: string;
  referencedFrom: string;
}

function extractJALTargets(
  matches: Match[],
  romBytes: Uint8Array,
  header: ReturnType<typeof parseN64Header>
): AdditionalLabel[] {
  const labels: AdditionalLabel[] = [];
  const knownAddresses = new Set<number>();
  const knownSymbols = new Map<number, Set<string>>();

  // Mark all known function addresses and symbols from matches
  for (const match of matches) {
    knownAddresses.add(match.virtualAddress);
    if (!knownSymbols.has(match.virtualAddress)) {
      knownSymbols.set(match.virtualAddress, new Set());
    }
    for (const symbol of match.symbols) {
      knownSymbols.get(match.virtualAddress)!.add(symbol);
    }
  }

  // Process JAL relocations from each match
  for (const match of matches) {
    const sig = match.signature;

    for (let i = 0; i < sig.relocationsLength(); i++) {
      const reloc = sig.relocations(i);
      if (!reloc) continue;

      // Only process R_MIPS_26 (JAL/J instructions)
      if (reloc.type() !== RelocationType.R_MIPS_26) continue;

      const relocOffset = reloc.offset();
      const romAddr = match.romOffset + relocOffset;

      // Read the JAL instruction from ROM (big-endian)
      if (romAddr + 4 > romBytes.length) continue;

      const instruction = (
        (romBytes[romAddr] << 24) |
        (romBytes[romAddr + 1] << 16) |
        (romBytes[romAddr + 2] << 8) |
        romBytes[romAddr + 3]
      ) >>> 0;

      // Extract target from JAL instruction
      // JAL format: [opcode:6][target:26]
      const target26 = instruction & 0x03FFFFFF;
      const targetAddr = target26 << 2;

      // Get symbol name and addend
      const symbolName = reloc.symbol() || 'unknown';
      const addend = reloc.addend();

      // Debug: Check if the relocation in the object has a non-zero addend
      if (addend !== 0 && options.verbose) {
        const addendStr = addend > 0 ? `+0x${addend.toString(16)}` : `-0x${(-addend).toString(16)}`;
        console.log(`[DEBUG] Relocation in ${match.objectName} at offset 0x${relocOffset.toString(16)}: ${symbolName}${addendStr} (object file has non-zero addend)`);
      }

      // Calculate virtual address of this instruction
      const instrVAddr = romOffsetToVirtualAddress(romAddr, header);

      // JAL target uses upper 4 bits of delay slot PC
      // Delay slot is at instrVAddr + 4
      const delaySlotPC = instrVAddr + 4;
      const pcRegion = delaySlotPC & 0xF0000000;
      const jalTarget = (pcRegion | targetAddr) >>> 0;

      // Skip module-internal calls (symbol is ".text")
      if (symbolName === '.text') continue;

      const symbolsAtTarget = knownSymbols.get(jalTarget);

      // Only add if it's either a completely new address, or a new symbol name at a known address
      if (!symbolsAtTarget || !symbolsAtTarget.has(symbolName)) {
        labels.push({
          virtualAddress: jalTarget,
          name: symbolName,
          referencedFrom: match.objectName,
        });

        // Track this new symbol
        if (!knownSymbols.has(jalTarget)) {
          knownSymbols.set(jalTarget, new Set());
        }
        knownSymbols.get(jalTarget)!.add(symbolName);
      }
    }
  }

  // Sort by address
  return labels.sort((a, b) => a.virtualAddress - b.virtualAddress);
}

function buildKnownSymbolMap(
  certainMatches: Match[],
  jalLabels: AdditionalLabel[]
): Map<number, Set<string>> {
  const symbolMap = new Map<number, Set<string>>();

  // Add symbols from certain matches
  for (const match of certainMatches) {
    if (!symbolMap.has(match.virtualAddress)) {
      symbolMap.set(match.virtualAddress, new Set());
    }
    for (const symbol of match.symbols) {
      symbolMap.get(match.virtualAddress)!.add(symbol);
    }
  }

  // Add symbols from JAL relocations
  for (const label of jalLabels) {
    if (!symbolMap.has(label.virtualAddress)) {
      symbolMap.set(label.virtualAddress, new Set());
    }
    symbolMap.get(label.virtualAddress)!.add(label.name);
  }

  return symbolMap;
}

function validatePotentialMatch(
  match: Match,
  knownSymbols: Map<number, Set<string>>
): boolean {
  // Check if this potential match has symbols that align with known addresses
  let matchedSymbols = 0;
  let totalSymbols = 0;

  for (const symbol of match.symbols) {
    totalSymbols++;
    const symbolsAtAddress = knownSymbols.get(match.virtualAddress);
    if (symbolsAtAddress && symbolsAtAddress.has(symbol)) {
      matchedSymbols++;
    }
  }

  // If any symbols match, consider this potential match valid
  return matchedSymbols > 0;
}

function validateByCallTargets(
  match: Match,
  romBytes: Uint8Array,
  header: ReturnType<typeof parseN64Header>,
  certainAddresses: Set<number>
): boolean {
  // Check if this possible match has JAL calls to certain objects
  const sig = match.signature;

  for (let i = 0; i < sig.relocationsLength(); i++) {
    const reloc = sig.relocations(i);
    if (!reloc) continue;

    // Only process R_MIPS_26 (JAL/J instructions)
    if (reloc.type() !== RelocationType.R_MIPS_26) continue;

    const relocOffset = reloc.offset();
    const romAddr = match.romOffset + relocOffset;

    // Read the JAL instruction from ROM (big-endian)
    if (romAddr + 4 > romBytes.length) continue;

    const instruction = (
      (romBytes[romAddr] << 24) |
      (romBytes[romAddr + 1] << 16) |
      (romBytes[romAddr + 2] << 8) |
      romBytes[romAddr + 3]
    ) >>> 0;

    // Extract target from JAL instruction
    const target26 = instruction & 0x03FFFFFF;
    const targetAddr = target26 << 2;

    // Calculate virtual address of this instruction
    const instrVAddr = romOffsetToVirtualAddress(romAddr, header);
    const delaySlotPC = instrVAddr + 4;
    const pcRegion = delaySlotPC & 0xF0000000;
    const jalTarget = (pcRegion | targetAddr) >>> 0;

    // Check if this JAL target is a certain match
    if (certainAddresses.has(jalTarget)) {
      return true;
    }
  }

  return false;
}

function filterPotentialMatches(
  potentialMatches: Match[],
  knownSymbols: Map<number, Set<string>>
): Match[] {
  return potentialMatches.filter(match => validatePotentialMatch(match, knownSymbols));
}

function formatJSON(results: MatchResults) {
  const output = {
    segments: results.certain.map(match => ({
      rom_address: `0x${match.romOffset.toString(16)}`,
      virtual_address: `0x${match.virtualAddress.toString(16)}`,
      object: match.objectName,
      size: match.size,
      tags: match.tags,
      symbols: match.symbols,
    })),
    stats: {
      segments: results.certain.length,
      symbols: results.certain.reduce((sum, m) => sum + m.symbols.length, 0),
    },
  };

  console.log(JSON.stringify(output, null, 2));
}

function formatSplat(
  results: MatchResults,
  romBytes: Uint8Array,
  header: ReturnType<typeof parseN64Header>,
  align: number
) {
  const GREEN = '\x1b[32m';
  const RESET = '\x1b[0m';

  // Check for duplicate object names in certain matches
  // If an object appears multiple times, move ALL instances to possible
  const objectCounts = new Map<string, number>();
  for (const match of results.certain) {
    objectCounts.set(match.objectName, (objectCounts.get(match.objectName) || 0) + 1);
  }

  const duplicateObjects = new Set<string>();
  for (const [objectName, count] of objectCounts) {
    if (count > 1) {
      duplicateObjects.add(objectName);
    }
  }

  // Separate certain matches: keep only non-duplicates
  let certain = results.certain.filter(m => !duplicateObjects.has(m.objectName));
  let possible = [...results.possible];

  // Move duplicate certain matches to possible
  for (const match of results.certain) {
    if (duplicateObjects.has(match.objectName)) {
      possible.push(match);
    }
  }

  // Filter matches to only include those at aligned addresses
  const alignedCertain = certain.filter(m => m.romOffset % align === 0);

  // Extract JAL targets from certain matches to build known symbol map
  const jalLabels = extractJALTargets(alignedCertain, romBytes, header);
  const knownSymbols = buildKnownSymbolMap(alignedCertain, jalLabels);

  // Build set of certain match addresses for call target validation
  const certainAddresses = new Set<number>();
  for (const match of alignedCertain) {
    certainAddresses.add(match.virtualAddress);
    // Also add all symbol addresses from certain matches
    const sig = match.signature;
    for (let i = 0; i < sig.symbolsLength(); i++) {
      const sym = sig.symbols(i);
      if (sym) {
        certainAddresses.add(match.virtualAddress + sym.address());
      }
    }
  }

  // Validate possible matches against known symbols
  const alignedPossible = possible.filter(m => m.romOffset % align === 0);
  const validatedBySymbols = filterPotentialMatches(alignedPossible, knownSymbols);

  // Validate by call targets (check if they call certain objects)
  const remainingPossible = alignedPossible.filter(m => !validatedBySymbols.includes(m));
  const validatedByCallTargets = remainingPossible.filter(m =>
    validateByCallTargets(m, romBytes, header, certainAddresses)
  );

  // Combine all validated matches
  let validatedPossible = [...validatedBySymbols, ...validatedByCallTargets];

  // Remove offsets where multiple different object files match (ambiguous)
  const offsetToObjects = new Map<number, Set<string>>();
  for (const match of validatedPossible) {
    if (!offsetToObjects.has(match.romOffset)) {
      offsetToObjects.set(match.romOffset, new Set());
    }
    offsetToObjects.get(match.romOffset)!.add(match.objectName);
  }

  const ambiguousOffsets = new Set<number>();
  for (const [offset, objects] of offsetToObjects) {
    if (objects.size > 1) {
      ambiguousOffsets.add(offset);
    }
  }

  // Filter out ambiguous matches
  validatedPossible = validatedPossible.filter(m => !ambiguousOffsets.has(m.romOffset));
  const unvalidatedPossible = alignedPossible.filter(m => !validatedPossible.includes(m));

  // Combine certain and validated possible matches
  const matches = [...alignedCertain, ...validatedPossible].sort((a, b) => a.romOffset - b.romOffset);

  // Track which matches are validated (for green coloring)
  const validatedRomOffsets = new Set(validatedPossible.map(m => m.romOffset));

  // Build segment list with gaps
  const segments: Array<{
    romOffset: number;
    objectPath?: string;
    library?: string;
    versions?: string[];
    isValidated?: boolean;
  }> = [];

  let lastEnd = 0;

  for (const match of matches) {
    // If there's a gap, add placeholder
    if (match.romOffset > lastEnd && lastEnd > 0) {
      segments.push({ romOffset: lastEnd });
    }

    // Get unique library name (should all be the same)
    const library = match.tags[0]?.library || 'unknown';

    // Get unique versions (deduplicate)
    const versions = Array.from(new Set(match.tags.map(t => t.version))).sort();

    const objectPath = `${library}/${match.objectName}`;

    segments.push({
      romOffset: match.romOffset,
      objectPath,
      library,
      versions,
      isValidated: validatedRomOffsets.has(match.romOffset)
    });

    lastEnd = match.romOffset + match.size;
  }

  // Print segment table
  console.log('# Segment table\n');
  for (const seg of segments) {
    const offset = `0x${seg.romOffset.toString(16).toUpperCase()}`;
    if (seg.objectPath) {
      const versionComment = seg.versions!.join(' ');
      const line = `- [${offset}, asm, ${seg.objectPath}] # ${seg.library} ${versionComment}`;
      if (seg.isValidated) {
        console.log(`${GREEN}${line}${RESET}`);
      } else {
        console.log(line);
      }
    } else {
      console.log(`- [${offset}, asm]`);
    }
  }

  // Extract additional labels from JAL relocations
  // Note: We already extracted from certain matches, now add from validated possible
  const additionalLabelsFromPossible = extractJALTargets(validatedPossible, romBytes, header);
  const additionalLabels = [...jalLabels, ...additionalLabelsFromPossible]
    .sort((a, b) => a.virtualAddress - b.virtualAddress);

  // Build combined symbol list
  interface SymbolEntry {
    name: string;
    address: number;
    isFromRelocation: boolean;
    referencedFrom?: string;
    isFromValidated?: boolean;
  }

  const allSymbols: SymbolEntry[] = [];

  // Build map of direct symbols for deduplication
  const directSymbols = new Map<string, number>(); // symbol name -> address

  // Add symbols from matches
  for (const match of matches) {
    const sig = match.signature;
    const isValidated = validatedRomOffsets.has(match.romOffset);

    for (const symbol of match.symbols) {
      // Look up symbol's offset in the signature
      let symbolOffset = 0;
      for (let i = 0; i < sig.symbolsLength(); i++) {
        const sym = sig.symbols(i);
        if (sym && sym.name() === symbol) {
          symbolOffset = sym.address();
          break;
        }
      }

      const symbolAddress = match.virtualAddress + symbolOffset;
      allSymbols.push({
        name: symbol,
        address: symbolAddress,
        isFromRelocation: false,
        isFromValidated: isValidated,
        referencedFrom: isValidated ? match.objectName : undefined,
      });
      // Track for deduplication
      directSymbols.set(`${symbol}@${symbolAddress.toString(16)}`, symbolAddress);
    }
  }

  // Add additional labels from JAL relocations (filter duplicates)
  for (const label of additionalLabels) {
    const key = `${label.name}@${label.virtualAddress.toString(16)}`;
    // Only add if not already present as a direct symbol at same address
    if (!directSymbols.has(key)) {
      allSymbols.push({
        name: label.name,
        address: label.virtualAddress,
        isFromRelocation: true,
        referencedFrom: label.referencedFrom,
      });
    }
  }

  // Sort by address
  allSymbols.sort((a, b) => a.address - b.address);

  // Print symbols
  console.log('\n# Symbols\n');

  for (const sym of allSymbols) {
    const vAddr = `0x${sym.address.toString(16).toUpperCase()}`;
    // Show symbols from validated matches and JAL relocations in green
    if (sym.isFromRelocation || sym.isFromValidated) {
      console.log(`${GREEN}${sym.name} = ${vAddr}; // type:func${RESET}`);
    } else {
      console.log(`${sym.name} = ${vAddr}; // type:func`);
    }
  }

  const totalSymbols = matches.reduce((sum, m) => sum + m.symbols.length, 0);
  console.log(`\n# Total: ${matches.length} segments (${alignedCertain.length} certain + ${validatedPossible.length} validated), ${totalSymbols} direct symbols, ${additionalLabels.length} symbols from relocations`);

  // Show potential (unvalidated) matches
  if (unvalidatedPossible.length > 0) {
    console.log(`\n# Potential matches (not validated): ${unvalidatedPossible.length}\n`);
    const sorted = unvalidatedPossible.sort((a, b) => a.romOffset - b.romOffset);
    for (const match of sorted) {
      const offset = `0x${match.romOffset.toString(16).toUpperCase()}`;
      const library = match.tags[0]?.library || 'unknown';
      const versions = Array.from(new Set(match.tags.map(t => t.version))).sort().join(' ');
      console.log(`- [${offset}, ${match.objectName}] # ${library} ${versions}`);
    }
  }
}

async function main() {
  if (options.verbose) {
    console.log('=== N64 ROM Signature Detector ===\n');
  }

  // Load database
  const db = loadDatabase(DATABASE);
  if (options.verbose) {
    console.log(`Database loaded: ${db.signaturesLength()} signatures\n`);
  }

  // Load ROM
  if (options.verbose) {
    console.log(`Loading ROM: ${options.rom}`);
  }
  const romBytes = new Uint8Array(readFileSync(options.rom));
  const header = parseN64Header(romBytes);
  if (options.verbose) {
    console.log(`ROM loaded: ${(romBytes.length / 1024 / 1024).toFixed(2)} MB\n`);
  }

  // Handle base address
  if (options.base !== undefined) {
    // User provided --base, use it
    header.cicOffset = options.base - 0x80000400;
    if (options.verbose) {
      console.log(`Using manually specified base address: 0x${options.base.toString(16).toUpperCase()}\n`);
    }
  } else {
    // Calculate CIC + base automatically
    if (header.cicOffset === null) {
      console.error('Error: CIC chip could not be auto-detected.');
      console.error('Please specify the base virtual address using --base parameter.');
      console.error('Example: --base 0x80000400');
      process.exit(1);
    }
    if (options.verbose) {
      const entryPoint = 0x80000400;
      const cicName = header.cicOffset === 0 ? '6102/7101' :
                      header.cicOffset === 0x100000 ? '6103/7103' : '6106/7106';
      if (header.cicOffset === 0) {
        console.log(`Detected CIC ${cicName}, entry point: 0x${entryPoint.toString(16).toUpperCase()}\n`);
      } else {
        console.log(`Detected CIC ${cicName}, entry point: 0x${entryPoint.toString(16).toUpperCase()} (header PC: 0x${header.programCounter.toString(16).toUpperCase()})\n`);
      }
    }
  }

  // Match signatures
  if (options.verbose) {
    console.log('Matching signatures...\n');
  }
  const startTime = performance.now();
  const results = matchROMv2(db, romBytes, {
    startOffset: options.start,
    endOffset: options.end,
    minSignatureSize: options.minSize,
    verbose: options.verbose,
  });
  const endTime = performance.now();
  const elapsedMs = (endTime - startTime).toFixed(2);
  if (options.verbose) {
    console.log(`Matching completed in ${elapsedMs}ms\n`);
  }

  // Format output
  if (options.format === 'json') {
    formatJSON(results);
  } else {
    formatSplat(results, romBytes, header, options.align);
  }
}

main().catch(err => {
  console.error('Error:', err.message);
  process.exit(1);
});
