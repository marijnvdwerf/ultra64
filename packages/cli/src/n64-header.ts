/**
 * CIC chip information.
 * The CIC (lockout chip) determines the offset between the header's program counter
 * and the actual RAM entry point where code execution begins.
 */
interface CICInfo {
  ntscName: string;
  palName: string;
  offset: number;  // Offset to subtract from header PC to get actual entry point
}

/**
 * CRC to CIC chip mapping.
 * The CRC is calculated from the IPL3 boot code (0x40 to 0x1000).
 */
const CRC_TO_CIC: Map<number, CICInfo> = new Map([
  [0x6170A4A1, { ntscName: '6101', palName: '7102', offset: 0x000000 }],
  [0x90BB6CB5, { ntscName: '6102', palName: '7101', offset: 0x000000 }],
  [0x0B050EE0, { ntscName: '6103', palName: '7103', offset: 0x100000 }],
  [0x98BC2C86, { ntscName: '6105', palName: '7105', offset: 0x000000 }],
  [0xACC8580A, { ntscName: '6106', palName: '7106', offset: 0x200000 }],
]);

/**
 * Calculate CRC32 of boot code to detect CIC chip.
 */
function calculateBootCRC(romBytes: Uint8Array): number {
  const bootCode = romBytes.slice(0x40, 0x1000);
  let crc = 0xFFFFFFFF;

  for (let i = 0; i < bootCode.length; i++) {
    crc ^= bootCode[i]!;
    for (let j = 0; j < 8; j++) {
      if (crc & 1) {
        crc = (crc >>> 1) ^ 0xEDB88320;
      } else {
        crc >>>= 1;
      }
    }
  }

  return (crc ^ 0xFFFFFFFF) >>> 0;
}

/**
 * Detect CIC chip offset from boot code.
 * Returns null if CIC cannot be detected.
 */
function detectCICOffset(romBytes: Uint8Array): number | null {
  const bootCRC = calculateBootCRC(romBytes);
  const cic = CRC_TO_CIC.get(bootCRC);

  if (cic) {
    return cic.offset;
  }

  // Return null if CIC not recognized (user must provide --base)
  return null;
}

/**
 * Parse N64 ROM header to understand memory layout.
 */

export interface N64Header {
  // PI BSD Domain 1 register
  clockRate: number;
  programCounter: number;  // Entry point
  release: number;
  crc1: number;
  crc2: number;

  // Game info
  name: string;
  manufacturerId: string;
  cartridgeId: string;
  countryCode: string;
  version: number;

  // Boot code region
  bootCodeStart: number;
  bootCodeEnd: number;

  // CIC chip detection
  cicOffset: number | null;  // Memory offset based on CIC chip, null if detection failed
}

/**
 * Parse N64 ROM header.
 *
 * N64 ROM header format (first 0x40 bytes):
 * 0x00: PI BSD Domain 1 register (0x80371240)
 * 0x04: Clock rate
 * 0x08: Program counter (boot address, typically 0x80000400)
 * 0x0C: Release address
 * 0x10: CRC1
 * 0x14: CRC2
 * 0x18-0x1F: Unknown
 * 0x20-0x33: Game name (20 bytes, padded with spaces)
 * 0x34-0x3A: Unknown
 * 0x3B: Manufacturer ID
 * 0x3C-0x3D: Cartridge ID
 * 0x3E: Country code
 * 0x3F: Version
 */
export function parseN64Header(romBytes: Uint8Array): N64Header {
  const view = new DataView(romBytes.buffer, romBytes.byteOffset, romBytes.byteLength);

  // Read header fields (big-endian)
  const clockRate = view.getUint32(0x04, false);
  const programCounter = view.getUint32(0x08, false);
  const release = view.getUint32(0x0C, false);
  const crc1 = view.getUint32(0x10, false);
  const crc2 = view.getUint32(0x14, false);

  // Read game name (20 bytes)
  const nameBytes = romBytes.slice(0x20, 0x34);
  const name = new TextDecoder().decode(nameBytes).trim();

  // Read manufacturer ID
  const manufacturerId = String.fromCharCode(romBytes[0x3B]!);

  // Read cartridge ID
  const cartridgeId = new TextDecoder().decode(romBytes.slice(0x3C, 0x3E));

  // Read country code
  const countryCode = String.fromCharCode(romBytes[0x3E]!);

  // Read version
  const version = romBytes[0x3F]!;

  // Boot code typically starts at 0x40 (after header) and ends at 0x1000
  const bootCodeStart = 0x40;
  const bootCodeEnd = 0x1000;

  // Detect CIC chip offset from boot code
  const cicOffset = detectCICOffset(romBytes);

  return {
    clockRate,
    programCounter,
    release,
    crc1,
    crc2,
    name,
    manufacturerId,
    cartridgeId,
    countryCode,
    version,
    bootCodeStart,
    bootCodeEnd,
    cicOffset,
  };
}

/**
 * Convert ROM offset to N64 virtual address.
 *
 * N64 ROMs are loaded into memory starting at 0x80000000 (cached) or 0xA0000000 (uncached).
 * The actual RAM entry point is calculated by subtracting the CIC offset from the header's PC:
 * - CIC 6102/7101: Entry point = Header PC - 0x000000 = 0x80000400
 * - CIC 6103/7103: Entry point = Header PC - 0x100000 = 0x80000400
 * - CIC 6106/7106: Entry point = Header PC - 0x200000 = 0x80000400
 *
 * For all CICs, ROM offset 0x1000 maps to the entry point at 0x80000400.
 *
 * Memory layout:
 * - ROM offset 0x1000 maps to RAM 0x80000400 (entry point)
 * - Boot code at 0x40-0x1000 is copied to 0xA4000040 (IPL3)
 */
export function romOffsetToVirtualAddress(
  romOffset: number,
  header: N64Header
): number {
  // Boot code region (0x40-0x1000) maps to 0xA4000040
  if (romOffset >= 0x40 && romOffset < 0x1000) {
    return 0xA4000000 + romOffset;
  }

  // Code/data region after 0x1000
  // Always use standard base address - CIC offset is just header lying
  if (romOffset >= 0x1000) {
    if (header.cicOffset === null) {
      throw new Error('CIC chip could not be detected. Please specify --base parameter.');
    }
    const STANDARD_BASE = 0x80000400;
    return STANDARD_BASE + (romOffset - 0x1000);
  }

  // Header region (0x00-0x40) - not executable
  return 0;
}
