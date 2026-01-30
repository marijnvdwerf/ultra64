/**
 * Load FlatBuffers signature database.
 */

import * as flatbuffers from 'flatbuffers';
import { SignatureDatabase } from '@ultra64/schema/signature-database';

export function loadDatabase(bytes: Uint8Array): SignatureDatabase {
  return SignatureDatabase.getRootAsSignatureDatabase(new flatbuffers.ByteBuffer(bytes));
}
