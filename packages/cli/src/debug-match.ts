/**
 * Debug tool: Compare ROM bytes against all signature variants for an object.
 * Shows byte-by-byte comparison with color coding.
 */

import { readFileSync } from 'node:fs';
import { loadDatabase } from './loader.js';
import { RelocationType } from '@ultra64/schema/relocation-type';
import type { ObjectSignature } from '@ultra64/schema/object-signature';

// ANSI color codes
const RESET = '\x1b[0m';
const GREEN = '\x1b[32m';   // Match
const RED = '\x1b[31m';     // Mismatch
const YELLOW = '\x1b[33m';  // Masked (relocation)
const CYAN = '\x1b[36m';    // Info
const BOLD = '\x1b[1m';
const DIM = '\x1b[2m';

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
        if (offset < textSize) mask[offset] &= 0xFC;
        if (offset + 1 < textSize) mask[offset + 1] = 0x00;
        if (offset + 2 < textSize) mask[offset + 2] = 0x00;
        if (offset + 3 < textSize) mask[offset + 3] = 0x00;
        break;

      case RelocationType.R_MIPS_HI16:
      case RelocationType.R_MIPS_LO16:
      case RelocationType.R_MIPS_GPREL16:
        if (offset + 2 < textSize) mask[offset + 2] = 0x00;
        if (offset + 3 < textSize) mask[offset + 3] = 0x00;
        break;
    }
  }

  return mask;
}

function compareBytes(
  romBytes: Uint8Array,
  romOffset: number,
  sig: ObjectSignature,
  mask: Uint8Array
): { matches: number; total: number; mismatches: number[] } {
  const textSize = sig.textBytesLength();
  let matches = 0;
  const mismatches: number[] = [];

  for (let i = 0; i < textSize; i++) {
    if (romOffset + i >= romBytes.length) break;

    const sigByte = sig.textBytes(i) ?? 0;
    const romByte = romBytes[romOffset + i];

    if ((romByte & mask[i]) === (sigByte & mask[i])) {
      matches++;
    } else {
      mismatches.push(i);
    }
  }

  return { matches, total: textSize, mismatches };
}

function formatHexDump(
  romBytes: Uint8Array,
  romOffset: number,
  sig: ObjectSignature,
  mask: Uint8Array
): string {
  const textSize = sig.textBytesLength();
  const lines: string[] = [];

  for (let lineStart = 0; lineStart < textSize; lineStart += 16) {
    const lineEnd = Math.min(lineStart + 16, textSize);
    const offsetStr = `${DIM}0x${(lineStart).toString(16).padStart(4, '0')}:${RESET}`;

    // Build hex bytes
    const hexBytes: string[] = [];
    for (let i = lineStart; i < lineEnd; i++) {
      const sigByte = sig.textBytes(i) ?? 0;
      const romByte = romBytes[romOffset + i] ?? 0;
      const maskByte = mask[i];

      let color = '';
      if (maskByte === 0x00) {
        // Fully masked (relocation)
        color = YELLOW;
      } else if ((romByte & maskByte) === (sigByte & maskByte)) {
        // Match
        color = GREEN;
      } else {
        // Mismatch
        color = RED;
      }

      hexBytes.push(`${color}${romByte.toString(16).padStart(2, '0')}${RESET}`);
    }

    // Build comparison line (signature bytes)
    const sigBytes: string[] = [];
    for (let i = lineStart; i < lineEnd; i++) {
      const sigByte = sig.textBytes(i) ?? 0;
      const maskByte = mask[i];

      let color = DIM;
      if (maskByte === 0x00) {
        color = YELLOW + DIM;
      }

      sigBytes.push(`${color}${sigByte.toString(16).padStart(2, '0')}${RESET}`);
    }

    lines.push(`  ${offsetStr} ${hexBytes.join(' ')}`);
    lines.push(`  ${' '.repeat(8)} ${sigBytes.join(' ')} ${DIM}(signature)${RESET}`);
  }

  return lines.join('\n');
}

async function main() {
  const args = process.argv.slice(2);

  if (args.length < 3) {
    console.log(`
${BOLD}Debug Match Tool${RESET}

Usage:
  bun run src/debug-match.ts <database.fb> <rom.z64> <offset-hex> <object-name>

Example:
  bun run src/debug-match.ts ../signatures.fb rom.z64 0x33380 stopthread.o

Shows byte-by-byte comparison of ROM against all signature variants.

Color coding:
  ${GREEN}Green${RESET}  = Match
  ${RED}Red${RESET}    = Mismatch
  ${YELLOW}Yellow${RESET} = Masked (relocation, not compared)
`);
    process.exit(1);
  }

  const dbPath = args[0];
  const romPath = args[1];
  const offset = parseInt(args[2], 16);
  const objectName = args[3];

  // Load database and ROM
  console.log(`${CYAN}Loading database: ${dbPath}${RESET}`);
  const db = loadDatabase(dbPath);

  console.log(`${CYAN}Loading ROM: ${romPath}${RESET}`);
  const romBytes = new Uint8Array(readFileSync(romPath));

  console.log(`${CYAN}Searching for object: ${objectName}${RESET}`);
  console.log(`${CYAN}ROM offset: 0x${offset.toString(16)}${RESET}\n`);

  // Find all signatures for this object
  const signatures: Array<{ sig: ObjectSignature; index: number }> = [];

  for (let i = 0; i < db.signaturesLength(); i++) {
    const sig = db.signatures(i);
    if (!sig) continue;

    for (let j = 0; j < sig.tagsLength(); j++) {
      const tag = sig.tags(j);
      if (tag?.objectName() === objectName) {
        signatures.push({ sig, index: i });
        break;
      }
    }
  }

  if (signatures.length === 0) {
    console.log(`${RED}No signatures found for ${objectName}${RESET}`);
    process.exit(1);
  }

  console.log(`${BOLD}Found ${signatures.length} signature variants:${RESET}\n`);

  // Compare each variant
  for (const { sig, index } of signatures) {
    const textSize = sig.textBytesLength();
    const mask = computeRelocationMask(sig);
    const result = compareBytes(romBytes, offset, sig, mask);

    // Get tags
    const tags: string[] = [];
    for (let i = 0; i < sig.tagsLength(); i++) {
      const tag = sig.tags(i);
      if (tag) {
        tags.push(`${tag.version()}/${tag.library()}`);
      }
    }

    // Calculate match percentage
    const matchPercent = ((result.matches / result.total) * 100).toFixed(1);
    const color = result.matches === result.total ? GREEN : RED;

    console.log(`${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}`);
    console.log(`${BOLD}Signature #${index}${RESET}`);
    console.log(`  Size: ${textSize} bytes`);
    console.log(`  Tags: ${tags.slice(0, 3).join(', ')}${tags.length > 3 ? ` (+${tags.length - 3} more)` : ''}`);
    console.log(`  Relocations: ${sig.relocationsLength()}`);
    console.log(`  Match: ${color}${result.matches}/${result.total} bytes (${matchPercent}%)${RESET}`);

    if (result.mismatches.length > 0 && result.mismatches.length <= 20) {
      console.log(`  Mismatches at offsets: ${result.mismatches.map(o => `0x${o.toString(16)}`).join(', ')}`);
    }

    console.log();
    console.log(formatHexDump(romBytes, offset, sig, mask));
    console.log();
  }

  // Find best match
  const best = signatures
    .map(({ sig, index }) => ({
      sig,
      index,
      result: compareBytes(romBytes, offset, sig, computeRelocationMask(sig))
    }))
    .sort((a, b) => b.result.matches - a.result.matches)[0];

  console.log(`${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}`);
  console.log(`${BOLD}${CYAN}Best match: Signature #${best.index}${RESET}`);
  console.log(`${CYAN}Match rate: ${((best.result.matches / best.result.total) * 100).toFixed(1)}% (${best.result.matches}/${best.result.total} bytes)${RESET}`);

  if (best.result.matches === best.result.total) {
    console.log(`${GREEN}${BOLD}✓ PERFECT MATCH!${RESET}`);
  } else {
    console.log(`${RED}✗ No perfect match found${RESET}`);
  }
}

main().catch(err => {
  console.error(`${RED}Error: ${err.message}${RESET}`);
  process.exit(1);
});
