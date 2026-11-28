// Runtime databases and their journals may contain private settings and key material.
const databaseName = /\.(?:db3?|sqlite[23]?|sqlitedb|s3db)$|-(?:wal2?|shm|journal)$/i;
const databaseHeader = Buffer.from("SQLite format 3\0", "ascii");
const rollbackHeader = Buffer.from([0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);

export function assertPublicAsset(filename: string, prefix: Buffer): void {
  const word = prefix.length >= 32 ? prefix.readUInt32BE(0) : 0;
  if (databaseName.test(filename) || prefix.subarray(0, databaseHeader.length).equals(databaseHeader)
      || word === 0x377f0682 || word === 0x377f0683 || prefix.subarray(0, rollbackHeader.length).equals(rollbackHeader)) {
    throw new Error(`Файл SQLite или его журнал нельзя публиковать: ${filename}`);
  }
}
