using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace AnimeStudio
{
    public class VFSFile
    {
        private List<BundleFile.StorageBlock> m_BlocksInfo;
        private List<BundleFile.Node> m_DirectoryInfo;
        private readonly byte[] endfieldVfsKey;
        private readonly bool usesCustomEndfieldVfsKey;

        public BundleFile.Header m_Header;
        public List<StreamFile> fileList;
        public long Offset;

        public VFSFile(FileReader reader, string path, GameType game)
        {
            Offset = reader.Position;
            reader.Endian = EndianType.BigEndian;

            if (game == GameType.ArknightsEndfield)
            {
                endfieldVfsKey = EndfieldBundleCrypto.VfsKey;
                usesCustomEndfieldVfsKey = !endfieldVfsKey.AsSpan().SequenceEqual(CryptoHelper.VFSAESKey);
                EndfieldResourceKeyClient.RefreshIfDue();
            }


            if (!VFSUtils.IsValidHeader(reader, game))
            {
                throw new Exception("Not a VFS file / VFS version mismatch");
            }

            // read header
            reader.ReadBytes(8);
            m_Header = VFSUtils.ReadHeader(reader, game);
            Logger.Verbose($"Header : {m_Header.ToString()}");

            // go to blocks info
            uint blockInfosOffset;

            if ((m_Header.flags & ArchiveFlags.BlocksInfoAtTheEnd) != 0)
                blockInfosOffset = (uint)(m_Header.size) - m_Header.compressedBlocksInfoSize;
            else
            {
                if (m_Header.encFlags >= 7)
                    blockInfosOffset = 48;
                else
                    blockInfosOffset = 40;
            }

            reader.Position = Offset + blockInfosOffset;
            try
            {
                ReadBlocksInfoAndDirectory(reader, game);
            }
            catch (Exception ex) when (usesCustomEndfieldVfsKey
                && ((int)m_Header.flags & 0x3F) != 0
                && (ex is IOException or InvalidDataException or ArgumentOutOfRangeException or IndexOutOfRangeException))
            {
                Logger.ErrorSilently($"Skipping {reader.FileName} because its Endfield VFS block table could not be read with the configured descriptor.", ex);
                fileList = new List<StreamFile>();
                return;
            }

            // go to data
            uint dataOffset;

            if (m_Header.encFlags >= 7)
                dataOffset = 48;
            else
                dataOffset = 40;
            if (((m_Header.flags) & ArchiveFlags.BlocksInfoAtTheEnd) == 0)
            {
                var temp = m_Header.compressedBlocksInfoSize;
                if (((m_Header.flags) & ArchiveFlags.BlockInfoNeedPaddingAtStart) != 0)
                    temp = (temp + 15) & 0xFFFFFFF0;
                dataOffset += temp;
            }

            reader.Position = Offset + dataOffset;

            //
            using var blocksStream = CreateBlocksStream(path);
            var unavailable = ReadBlocks(reader, blocksStream, game);
            ReadFiles(blocksStream, path, unavailable);
        }

        private void ReadBlocksInfoAndDirectory(FileReader reader, GameType game)
        {
            byte[] blocksInfoBytes = reader.ReadBytes((int)m_Header.compressedBlocksInfoSize);

            MemoryStream blocksInfoUncompressedStream = new MemoryStream();
            if (((int)m_Header.flags & 0x3F) != 0)
            {
                // compressed + encrypted
                VFSUtils.DecryptBlock(blocksInfoBytes, game, endfieldVfsKey);

                var uncompressedSize = m_Header.uncompressedBlocksInfoSize;
                var blocksInfoBytesSpan = blocksInfoBytes.AsSpan(0, blocksInfoBytes.Length);
                var uncompressedBytes = ArrayPool<byte>.Shared.Rent((int)uncompressedSize);

                try
                {
                    var uncompressedBytesSpan = uncompressedBytes.AsSpan(0, (int)uncompressedSize);
                    // normal LZ4
                    var numWrite = LZ4.Instance.Decompress(blocksInfoBytesSpan, uncompressedBytesSpan);

                    if (numWrite != uncompressedSize)
                    {
                        throw new IOException($"Lz4 decompression error, write {numWrite} bytes but expected {uncompressedSize} bytes");
                    }
                    blocksInfoUncompressedStream = new MemoryStream(uncompressedBytesSpan.ToArray());
                } catch (Exception e)
                {
                    throw new IOException($"Lz4 decompression error {e.Message}", e);
                } finally
                {
                    ArrayPool<byte>.Shared.Return(uncompressedBytes);
                }
            } else
            {
                blocksInfoUncompressedStream = new MemoryStream(blocksInfoBytes);
            }

            // read
            using (var blocksInfoReader = new EndianBinaryReader(blocksInfoUncompressedStream))
            {
                reader.Endian = EndianType.BigEndian;
                m_BlocksInfo = VFSUtils.ReadBlocksInfos(blocksInfoReader, game);
                m_DirectoryInfo = VFSUtils.ReadDirectoryInfos(blocksInfoReader, game);
            }
        }

        private Stream CreateBlocksStream(string path)
        {
            Stream blocksStream;
            var uncompressedSizeSum = m_BlocksInfo.Sum(x => (long)x.uncompressedSize);
            Logger.Verbose($"Total size of decompressed blocks: 0x{uncompressedSizeSum:X8}");
            if (uncompressedSizeSum >= int.MaxValue)
                blocksStream = new FileStream(path + ".temp", FileMode.Create, FileAccess.ReadWrite, FileShare.None, 4096, FileOptions.DeleteOnClose);
            else
                blocksStream = new MemoryStream((int)uncompressedSizeSum);
            return blocksStream;
        }

        private List<PartialVfsStream.Range> ReadBlocks(FileReader reader, Stream blocksStream, GameType game)
        {
            var unavailable = new List<PartialVfsStream.Range>();
            for (int i = 0; i < m_BlocksInfo.Count; i++)
            {
                var blockInfo = m_BlocksInfo[i];
                var compressionType = (int)(blockInfo.flags & StorageBlockFlags.CompressionTypeMask);
                Logger.Verbose($"Block compression type {compressionType}");

                if (game == GameType.ArknightsEndfield && (blockInfo.flags & StorageBlockFlags.EndfieldEncrypted) != 0)
                {
                    var start = blocksStream.Position;
                    var end = checked(start + blockInfo.uncompressedSize);

                    if (blockInfo.compressedSize > reader.Remaining)
                    {
                        throw new EndOfStreamException($"Truncated Endfield VFS block {i}.");
                    }

                    var decoded = false;
                    string failure;
                    if (blockInfo.compressedSize > int.MaxValue || blockInfo.uncompressedSize > int.MaxValue)
                    {
                        reader.Position += blockInfo.compressedSize;
                        failure = $"Endfield VFS block {i} is too large for the current decryptor.";
                    }
                    else
                    {
                        decoded = TryReadEncryptedBlock(reader, blocksStream, blockInfo, i, start, out failure);
                    }

                    if (!decoded)
                    {
                        Logger.ErrorSilently(failure);
                        MarkUnavailable(blocksStream, unavailable, new PartialVfsStream.Range(start, end, i));
                    }
                    continue;
                }

                switch (compressionType)
                {
                    case 0:
                        var size = checked((int)blockInfo.uncompressedSize);
                        var raw = reader.ReadBytes(size);
                        if (raw.Length != size)
                        {
                            throw new EndOfStreamException($"Truncated VFS block {i}.");
                        }
                        blocksStream.Write(raw);
                        break;
                    case 5:
                        var compressedSize = checked((int)blockInfo.compressedSize);
                        var uncompressedSize = checked((int)blockInfo.uncompressedSize);

                        var compressedBytes = ArrayPool<byte>.Shared.Rent(compressedSize);
                        var uncompressedBytes = ArrayPool<byte>.Shared.Rent(uncompressedSize);

                        var compressedBytesSpan = compressedBytes.AsSpan(0, compressedSize);
                        var uncompressedBytesSpan = uncompressedBytes.AsSpan(0, uncompressedSize);

                        try
                        {
                            reader.BaseStream.ReadExactly(compressedBytesSpan);

                            VFSUtils.DecryptBlock(compressedBytesSpan, game, endfieldVfsKey);

                            try
                            {
                                var numWrite = LZ4Inv.Instance.Decompress(compressedBytesSpan, uncompressedBytesSpan);
                                if (numWrite != uncompressedSize)
                                {
                                    throw new InvalidDataException($"VFS block {i} decompressed to {numWrite} bytes, expected {uncompressedSize}.");
                                }
                            }
                            catch (Exception ex) when (usesCustomEndfieldVfsKey
                                && (ex is InvalidDataException or ArgumentOutOfRangeException or IndexOutOfRangeException))
                            {
                                Logger.ErrorSilently($"Skipping Endfield VFS block {i} in {reader.FileName} after decoding with the configured descriptor.", ex);
                                var start = blocksStream.Position;
                                MarkUnavailable(blocksStream, unavailable, new PartialVfsStream.Range(start, checked(start + uncompressedSize), i));
                                break;
                            }

                            blocksStream.Write(uncompressedBytesSpan);
                        }
                        finally
                        {
                            ArrayPool<byte>.Shared.Return(compressedBytes, true);
                            ArrayPool<byte>.Shared.Return(uncompressedBytes, true);
                        }

                        break;
                    default:
                        throw new Exception($"Unsupported block compression type {compressionType}");
                }
            }
            if (unavailable.Count != 0)
            {
                Logger.ErrorSilently($"{reader.FileName} has {unavailable.Count} Endfield VFS blocks that could not be decrypted. Assets that use those blocks will be skipped.");
            }
            return unavailable;
        }

        private static void MarkUnavailable(Stream blocksStream, List<PartialVfsStream.Range> unavailable, PartialVfsStream.Range range)
        {
            unavailable.Add(range);
            // Keep file offsets intact. PartialVfsStream guards reads into these ranges.
            blocksStream.SetLength(range.End);
            blocksStream.Position = range.End;
        }

        private static bool TryReadEncryptedBlock(
            FileReader reader,
            Stream blocksStream,
            BundleFile.StorageBlock blockInfo,
            int blockIndex,
            long outputOffset,
            out string failure)
        {
            failure = null;
            var compressedSize = checked((int)blockInfo.compressedSize);
            var compressedBytes = ArrayPool<byte>.Shared.Rent(compressedSize);
            var candidateBytes = ArrayPool<byte>.Shared.Rent(compressedSize);

            try
            {
                var compressedSpan = compressedBytes.AsSpan(0, compressedSize);
                var candidateSpan = candidateBytes.AsSpan(0, compressedSize);
                reader.BaseStream.ReadExactly(compressedSpan);

                string onlineFailure = null;
                if (blockInfo.keyId.HasValue
                    && EndfieldBundleKeyStore.TryGetKey(blockInfo.keyId.Value, out var key))
                {
                    compressedSpan.CopyTo(candidateSpan);
                    EndfieldBundleCrypto.DecryptBlockPayload(candidateSpan, key, outputOffset);
                    if (TryWriteDecryptedBlock(candidateSpan, blocksStream, blockInfo, blockIndex, out onlineFailure))
                    {
                        return true;
                    }
                }

                if (blockInfo.encodedKeySelector.HasValue
                    && blockInfo.flags == (StorageBlockFlags)0x85)
                {
                    compressedSpan.CopyTo(candidateSpan);
                    if (EndfieldBundleCrypto.TryDecryptEmbeddedBlockPayload(candidateSpan, blockInfo.encodedKeySelector.Value)
                        && TryWriteDecryptedBlock(candidateSpan, blocksStream, blockInfo, blockIndex, out failure))
                    {
                        return true;
                    }

                    if (failure == null)
                    {
                        failure = $"Endfield VFS block {blockIndex} has unsupported client-derived selector 0x{blockInfo.encodedKeySelector.Value:X8}.";
                    }
                }

                failure ??= blockInfo.keyId.HasValue
                    ? $"Endfield VFS block {blockIndex} key 0x{blockInfo.keyId.Value:X8} is unavailable."
                    : $"Endfield VFS block {blockIndex} has no decoded key ID.";
                if (!string.IsNullOrEmpty(onlineFailure))
                {
                    failure += $" Online-key attempt failed: {onlineFailure}";
                }
                return false;
            }
            catch (Exception ex)
            {
                failure = $"Failed to decrypt Endfield VFS block {blockIndex}: {ex.Message}";
                return false;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(compressedBytes, clearArray: true);
                ArrayPool<byte>.Shared.Return(candidateBytes, clearArray: true);
            }
        }

        private static bool TryWriteDecryptedBlock(
            ReadOnlySpan<byte> compressedBytes,
            Stream blocksStream,
            BundleFile.StorageBlock blockInfo,
            int blockIndex,
            out string failure)
        {
            failure = null;
            var uncompressedSize = checked((int)blockInfo.uncompressedSize);

            switch ((int)(blockInfo.flags & StorageBlockFlags.CompressionTypeMask))
            {
                case 0:
                    if (compressedBytes.Length != uncompressedSize)
                    {
                        failure = $"Endfield VFS block {blockIndex} has inconsistent uncompressed sizes.";
                        return false;
                    }

                    blocksStream.Write(compressedBytes);
                    return true;

                case 5:
                    var uncompressedBytes = ArrayPool<byte>.Shared.Rent(uncompressedSize);
                    try
                    {
                        var outputSpan = uncompressedBytes.AsSpan(0, uncompressedSize);
                        int written;
                        try
                        {
                            written = LZ4Inv.Instance.Decompress(compressedBytes, outputSpan);
                        }
                        catch (Exception ex)
                        {
                            failure = ex.Message;
                            return false;
                        }

                        if (written != uncompressedSize)
                        {
                            failure = $"Endfield VFS block {blockIndex} decompressed to {written} bytes, expected {uncompressedSize}.";
                            return false;
                        }

                        blocksStream.Write(outputSpan);
                        return true;
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(uncompressedBytes, clearArray: true);
                    }

                default:
                    failure = $"Endfield VFS block {blockIndex} uses unsupported compression type {(int)(blockInfo.flags & StorageBlockFlags.CompressionTypeMask)}.";
                    return false;
            }
        }

        private void ReadFiles(Stream blocksStream, string path, List<PartialVfsStream.Range> unavailable)
        {
            Logger.Verbose($"Writing files from blocks stream...");

            fileList = new List<StreamFile>();
            try
            {
                foreach (var node in m_DirectoryInfo)
                {
                    if (node.offset < 0 || node.size < 0 || node.offset > blocksStream.Length ||
                        node.size > blocksStream.Length - node.offset)
                    {
                        throw new InvalidDataException($"VFS entry {node.path} extends beyond its data.");
                    }

                    var end = node.offset + node.size;
                    var missing = unavailable.Where(range => range.Start < end && range.End > node.offset)
                        .Select(range => new PartialVfsStream.Range(Math.Max(0, range.Start - node.offset),
                            Math.Min(node.size, range.End - node.offset), range.BlockIndex)).ToArray();
                    var file = new StreamFile { path = node.path, fileName = Path.GetFileName(node.path) };
                    fileList.Add(file);
                    if (node.size < int.MaxValue)
                    {
                        file.stream = new MemoryStream((int)node.size);
                    }
                    else if (missing.Length != 0)
                    {
                        var tempPath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
                        file.stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.ReadWrite,
                            FileShare.None, 4096, FileOptions.DeleteOnClose);
                    }
                    else
                    {
                        var extractPath = path + "_unpacked" + Path.DirectorySeparatorChar;
                        Directory.CreateDirectory(extractPath);
                        file.stream = new FileStream(extractPath + file.fileName, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite);
                    }
                    blocksStream.Position = node.offset;
                    blocksStream.CopyTo(file.stream, node.size);
                    file.stream.Position = 0;
                    if (missing.Length != 0)
                    {
                        file.stream = new PartialVfsStream(file.stream, missing);
                    }
                }
            }
            catch
            {
                foreach (var file in fileList)
                {
                    file.stream?.Dispose();
                }
                throw;
            }
        }
    }
}
