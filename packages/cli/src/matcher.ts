/**
 * Improved two-phase ROM signature matching with grouping and classification.
 */

import { SignatureDatabase } from '@ultra64/schema/signature-database';
import { ObjectSignature } from '@ultra64/schema/object-signature';
import { RelocationType } from '@ultra64/schema/relocation-type';
import { parseN64Header, romOffsetToVirtualAddress } from './n64-header.js';

// Internal compiler symbols to filter out
const INTERNAL_SYMBOLS = new Set([
  'gcc2_compiled.',
  '__gnu_compiled_c',
  '.text',
  '.data',
  '.bss',
  '.rodata',
  '.sdata',
  '.sbss',
]);

// Symbols that start with these prefixes are internal
const INTERNAL_SYMBOL_PREFIXES = [
  '.L',      // Local labels like .Lfe1, .LM1
  '__Lfe',   // Function epilogue labels
  '__LM',    // Line markers
];

function isInternalSymbol(name: string): boolean {
  if (INTERNAL_SYMBOLS.has(name)) {
    return true;
  }
  return INTERNAL_SYMBOL_PREFIXES.some(prefix => name.startsWith(prefix));
}

function filterSymbols(sig: ObjectSignature): string[] {
  const symbols: string[] = [];
  for (let i = 0; i < sig.symbolsLength(); i++) {
    const sym = sig.symbols(i);
    const name = sym?.name();
    if (name && !isInternalSymbol(name)) {
      symbols.push(name);
    }
  }
  return symbols;
}

export interface Tag {
  library: string;
  version: string;
  variant: string;
  os: string;
  objectName: string;
  positionInLib: number;
}

export interface Match {
  objectName: string;
  romOffset: number;
  virtualAddress: number;
  size: number;
  certainty: 'certain' | 'possible';
  tags: Tag[];
  symbols: string[];
  signature: ObjectSignature;
}

export interface MatchResults {
  certain: Match[];
  possible: Match[];
}

/**
 * Convert bytes to big-endian 32-bit words.
 */
function bytesToWordsBE(bytes: Uint8Array): Uint32Array {
  const words = new Uint32Array(bytes.length / 4);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  for (let i = 0; i < words.length; i++) {
    words[i] = view.getUint32(i * 4, false); // false = big-endian
  }

  return words;
}

/**
 * Phase 1: Rough search using opcode masks.
 * Uses pre-masked ROM for faster comparison.
 */
function roughSearch(maskedRomWords: Uint32Array, opcodeMask: Uint32Array): number[] {
  const results: number[] = [];
  const maskLen = opcodeMask.length;

  for (let i = 0; i <= maskedRomWords.length - maskLen; i++) {
    let matches = true;

    for (let j = 0; j < maskLen; j++) {
      // Simple equality check (no bitwise operations needed)
      if (maskedRomWords[i + j] !== opcodeMask[j]) {
        matches = false;
        break;
      }
    }

    if (matches) {
      results.push(i * 4); // Return byte offset
    }
  }

  return results;
}

/**
 * Compute relocation mask for precise matching.
 */
function computeRelocationMask(sig: ObjectSignature): Uint8Array {
  const textSize = sig.textBytesLength();
  const mask = new Uint8Array(textSize);
  mask.fill(0xFF);

  for (let i = 0; i < sig.relocationsLength(); i++) {
    const reloc = sig.relocations(i);
    if (!reloc) continue;

    const offset = reloc.offset();
    const type = reloc.type();

    switch (type) {
      case RelocationType.R_MIPS_26:
        // JAL/J: keep only opcode (top 6 bits)
        if (offset < textSize) mask[offset] &= 0xFC;
        if (offset + 1 < textSize) mask[offset + 1] = 0x00;
        if (offset + 2 < textSize) mask[offset + 2] = 0x00;
        if (offset + 3 < textSize) mask[offset + 3] = 0x00;
        break;

      case RelocationType.R_MIPS_HI16:
      case RelocationType.R_MIPS_LO16:
        // LUI/ADDIU/ORI: keep opcode + registers (top 16 bits)
        if (offset + 2 < textSize) mask[offset + 2] = 0x00;
        if (offset + 3 < textSize) mask[offset + 3] = 0x00;
        break;

      case RelocationType.R_MIPS_GPREL16:
        // GP-relative: keep opcode + registers
        if (offset + 2 < textSize) mask[offset + 2] = 0x00;
        if (offset + 3 < textSize) mask[offset + 3] = 0x00;
        break;
    }
  }

  return mask;
}

/**
 * Phase 2: Precise check using relocation-aware masking.
 */
function preciseCheck(
  romBytes: Uint8Array,
  offset: number,
  sig: ObjectSignature,
  mask: Uint8Array
): boolean {
  const textSize = sig.textBytesLength();

  if (offset + textSize > romBytes.length) {
    return false;
  }

  for (let i = 0; i < textSize; i++) {
    const sigByte = sig.textBytes(i) ?? 0;
    const romByte = romBytes[offset + i];

    if ((romByte & mask[i]) !== (sigByte & mask[i])) {
      return false;
    }
  }

  return true;
}

/**
 * Match ROM against signature database with improved grouping.
 */
export function matchROMv2(
  db: SignatureDatabase,
  romBytes: Uint8Array,
  options: {
    startOffset?: number;
    endOffset?: number;
    minSignatureSize?: number;  // Minimum size for "certain" matches
    verbose?: boolean;
  } = {}
): MatchResults {
  const minSignatureSize = options.minSignatureSize ?? 32; // Default: 32 bytes minimum for certainty

  // Parse N64 header
  const header = parseN64Header(romBytes);

  if (options.verbose) {
    console.log(`ROM: ${header.name}`);
    console.log(`Entry point: 0x${header.programCounter.toString(16)}`);
    console.log(`CRC: 0x${header.crc1.toString(16)} 0x${header.crc2.toString(16)}`);
  }

  // Auto-detect search range based on header
  const startOffset = options.startOffset ?? 0x1000;
  const endOffset = options.endOffset ?? Math.min(romBytes.length, 0x1000000); // Default: 16MB

  // Extract ROM region and convert to words
  const romRegion = romBytes.slice(startOffset, endOffset);
  const romWords = bytesToWordsBE(romRegion);

  // Pre-compute opcode-masked ROM for fast rough search
  const maskedRomWords = new Uint32Array(romWords.length);
  for (let i = 0; i < romWords.length; i++) {
    maskedRomWords[i] = (romWords[i] & 0xFC000000) >>> 0;
  }

  if (options.verbose) {
    console.log(`\nSearching ROM region: 0x${startOffset.toString(16)} - 0x${endOffset.toString(16)}`);
    console.log(`Signatures in database: ${db.signaturesLength()}\n`);
  }

  // Map to track matches by ROM address
  const matchesByAddress = new Map<number, ObjectSignature[]>();

  // Iterate through all signatures
  for (let sigIdx = 0; sigIdx < db.signaturesLength(); sigIdx++) {
    const sig = db.signatures(sigIdx);
    if (!sig) continue;

    const textSize = sig.textBytesLength();
    if (textSize === 0) continue;

    // Get opcode mask
    const opcodeMaskIdx = sig.opcodeMaskIndex();
    const opcodeMaskObj = db.opcodeMasks(opcodeMaskIdx);
    if (!opcodeMaskObj) continue;

    // Convert opcode mask to Uint32Array
    const opcodeMaskBytes = new Uint8Array(opcodeMaskObj.maskLength());
    for (let i = 0; i < opcodeMaskObj.maskLength(); i++) {
      opcodeMaskBytes[i] = opcodeMaskObj.mask(i) ?? 0;
    }
    const opcodeMask = bytesToWordsBE(opcodeMaskBytes);

    // Phase 1: Rough search
    const roughMatches = roughSearch(maskedRomWords, opcodeMask);

    if (roughMatches.length === 0) continue;

    // Compute relocation mask for precise check
    const relocMask = computeRelocationMask(sig);

    // Phase 2: Precise check
    for (const roughOffset of roughMatches) {
      const absoluteOffset = startOffset + roughOffset;

      if (preciseCheck(romBytes, absoluteOffset, sig, relocMask)) {
        // Store match
        if (!matchesByAddress.has(absoluteOffset)) {
          matchesByAddress.set(absoluteOffset, []);
        }
        matchesByAddress.get(absoluteOffset)!.push(sig);
        break; // Found match, move to next signature
      }
    }
  }

  // Group matches by object name and classify
  const certain: Match[] = [];
  const possible: Match[] = [];

  for (const [romOffset, signatures] of matchesByAddress.entries()) {
    // Group signatures by object name
    const byObjectName = new Map<string, ObjectSignature[]>();

    for (const sig of signatures) {
      for (let i = 0; i < sig.tagsLength(); i++) {
        const tag = sig.tags(i);
        const objName = tag?.objectName();
        if (objName) {
          if (!byObjectName.has(objName)) {
            byObjectName.set(objName, []);
          }
          byObjectName.get(objName)!.push(sig);
          break; // Only need one tag to get the object name
        }
      }
    }

    // Create matches for each unique object name
    for (const [objectName, sigs] of byObjectName.entries()) {
      // Use the first signature as representative
      const sig = sigs[0];
      const size = sig.textBytesLength();

      // Collect all tags from all matching signatures
      const allTags: Tag[] = [];
      for (const s of sigs) {
        for (let i = 0; i < s.tagsLength(); i++) {
          const tag = s.tags(i);
          if (tag) {
            allTags.push({
              library: tag.library() ?? '',
              version: tag.version() ?? '',
              variant: tag.variant() ?? '',
              os: tag.os() ?? '',
              objectName: tag.objectName() ?? '',
              positionInLib: tag.positionInLib(),
            });
          }
        }
      }

      // Get filtered symbols
      const symbols = filterSymbols(sig);

      // Calculate virtual address
      const virtualAddress = romOffsetToVirtualAddress(romOffset, header);

      const match: Match = {
        objectName,
        romOffset,
        virtualAddress,
        size,
        certainty: 'certain', // Will adjust below
        tags: allTags,
        symbols,
        signature: sig,
      };

      // Classify as certain or possible
      // Certain if: size >= minSignatureSize AND only one object name at this address
      if (size >= minSignatureSize && byObjectName.size === 1) {
        certain.push(match);
      } else {
        match.certainty = 'possible';
        possible.push(match);
      }
    }
  }

  // Sort by ROM offset
  certain.sort((a, b) => a.romOffset - b.romOffset);
  possible.sort((a, b) => a.romOffset - b.romOffset);

  return { certain, possible };
}
