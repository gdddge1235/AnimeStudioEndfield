using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace AnimeStudio
{
    public static class EndfieldBundleKeyStore
    {
        private static readonly ConcurrentDictionary<uint, byte[]> Keys = new();

        public static bool TryGetKey(uint id, out byte[] key)
        {
            if (Keys.TryGetValue(id, out var cached))
            {
                key = cached;
                return true;
            }

            key = null;
            return false;
        }

        public static void ReplaceKeys(IEnumerable<KeyValuePair<uint, byte[]>> keys)
        {
            Keys.Clear();
            AddOrUpdateKeys(keys);
        }

        public static void AddOrUpdateKeys(IEnumerable<KeyValuePair<uint, byte[]>> keys)
        {
            foreach (var entry in keys)
            {
                if (entry.Value is { Length: 16 })
                {
                    Keys[entry.Key] = entry.Value.ToArray();
                }
            }
        }

        public static Dictionary<uint, byte[]> Snapshot()
        {
            var snapshot = new Dictionary<uint, byte[]>();
            foreach (var entry in Keys)
            {
                snapshot[entry.Key] = entry.Value.ToArray();
            }

            return snapshot;
        }

    }

    public static class EndfieldBundleCrypto
    {
        public const string DefaultVfsKeyDescriptor = "9f5429e217acc84bf48135d9bd7601c7";

        private const string LatestResourcesValueText = "J5UrEzDfdeCNM/Kdt+2SjBjygRZWi0AhvuVePAoQYjg=";
        private static byte[] vfsKey;

        internal static byte[] VfsKey => Volatile.Read(ref vfsKey) ?? CryptoHelper.VFSAESKey;

        private readonly record struct StreamSubstitution(byte Position, byte Multiplier, byte IndexMask, byte OutputMask);

        // Client-derived schedules for the two observed 0x85 selectors. These
        // values were cross-checked against AKEDatabase's independent decoder.
        private static readonly byte[] SelectorB0C1DD0BTemplate =
        {
            0xD1, 0x9A, 0x00, 0x00, 0x83, 0x00, 0x00, 0x94,
            0x00, 0x00, 0x6B, 0x7C, 0x00, 0x49, 0xEE, 0x00,
        };

        private static readonly StreamSubstitution[] SelectorB0C1DD0BLowRules =
        {
            new(12, 2, 0x5E, 0x83), new(9, 1, 0x2E, 0x6F),
            new(6, 1, 0x5B, 0x46), new(3, 3, 0xF9, 0x82),
        };

        private static readonly StreamSubstitution[] SelectorB0C1DD0BHighRules =
        {
            new(8, 3, 0xDB, 0x20), new(5, 2, 0x4B, 0x0B),
            new(2, 1, 0xCD, 0x27), new(15, 1, 0xF8, 0xC8),
        };

        private static readonly byte[] SelectorB0C9DD0BTemplate =
        {
            0xE8, 0x4F, 0x00, 0x00, 0x04, 0x00, 0x00, 0xDE,
            0x00, 0x00, 0x03, 0xAF, 0x00, 0x40, 0xE5, 0x00,
        };

        private static readonly StreamSubstitution[] SelectorB0C9DD0BLowRules =
        {
            new(12, 2, 0x5A, 0x02), new(9, 1, 0xEF, 0xA0),
            new(6, 1, 0x53, 0x74), new(3, 3, 0x04, 0x71),
        };

        private static readonly StreamSubstitution[] SelectorB0C9DD0BHighRules =
        {
            new(8, 3, 0x85, 0xDB), new(5, 2, 0x31, 0x4E),
            new(2, 1, 0xA2, 0x53), new(15, 1, 0x6C, 0x2B),
        };

        private static readonly uint[] CounterSeed =
        {
            0xA95E12C7 ^ 0x6AE642EB,
            0x8833DB04 ^ 0xA5C31E90,
            0x49770EF2 ^ 0x27B4D6F8,
            0x931CBA65 ^ 0xA5C31E90,
        };

        public static bool TrySetVfsKeyDescriptor(string descriptor)
        {
            if (!TryDecodeKeyDescriptor(descriptor, out var key))
            {
                return false;
            }

            Volatile.Write(ref vfsKey, key);
            return true;
        }

        public static bool TryDecodeKeyDescriptor(string descriptor, out byte[] key)
        {
            descriptor = descriptor?.Trim();
            if (descriptor?.Length != 32 || !descriptor.All(char.IsAsciiHexDigit))
            {
                key = null;
                return false;
            }

            key = DecodeHexKeyDescriptor(descriptor);
            return true;
        }

        internal static byte[] DecodeHexKeyDescriptor(string descriptor)
        {
            var key = Convert.FromHexString(descriptor);
            for (var i = 0; i < key.Length; i++)
            {
                key[i] ^= 0xA5;
            }

            return key;
        }

        public static bool TryDecodeResourceKeyValue(string encryptedValue, out byte[] key, out string error)
        {
            key = null;
            error = null;

            try
            {
                var payload = Convert.FromBase64String(encryptedValue);
                if (payload.Length < 32 || (payload.Length - 16) % 16 != 0)
                {
                    error = "ciphertext length is invalid";
                    return false;
                }

                var aesKey = Convert.FromBase64String(LatestResourcesValueText);
                var iv = payload.AsSpan(0, 16).ToArray();
                var ciphertext = payload.AsSpan(16).ToArray();

                using var aes = Aes.Create();
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = aesKey;
                aes.IV = iv;

                using var decryptor = aes.CreateDecryptor();
                var plaintext = decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
                if (!TryDecodeKeyDescriptor(Encoding.UTF8.GetString(plaintext), out key))
                {
                    error = "decrypted descriptor must contain 32 hexadecimal characters";
                    return false;
                }

                return true;
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
            {
                error = ex.Message;
                return false;
            }
        }

        public static void DecryptBlockPayload(Span<byte> data, ReadOnlySpan<byte> key, long offset = 0)
        {
            if (key.Length != 16)
            {
                throw new ArgumentException("Endfield bundle keys must be 16 bytes long.", nameof(key));
            }

            var roundKeys = ExpandTwoRounds(key);
            Span<byte> counterBlock = stackalloc byte[16];
            Span<byte> keystream = stackalloc byte[16];

            var dataOffset = 0;
            var absoluteOffset = (ulong)offset;
            while (dataOffset < data.Length)
            {
                var counter = checked((uint)(absoluteOffset >> 4));
                var positionInBlock = (int)(absoluteOffset & 0x0F);
                BinaryPrimitives.WriteUInt32LittleEndian(counterBlock, CounterSeed[0]);
                BinaryPrimitives.WriteUInt32LittleEndian(counterBlock[4..], CounterSeed[1]);
                BinaryPrimitives.WriteUInt32LittleEndian(counterBlock[8..], CounterSeed[2]);
                BinaryPrimitives.WriteUInt32LittleEndian(counterBlock[12..], CounterSeed[3] ^ counter);
                EncryptTwoRounds(counterBlock, roundKeys, keystream);

                var count = Math.Min(16 - positionInBlock, data.Length - dataOffset);
                for (var i = 0; i < count; i++)
                {
                    data[dataOffset + i] ^= keystream[positionInBlock + i];
                }

                dataOffset += count;
                absoluteOffset += (uint)count;
            }
        }

        /// <summary>
        /// Applies the client-derived stream transform selected by an encrypted
        /// Endfield storage block's encoded four-byte extension.
        /// </summary>
        public static bool TryDecryptEmbeddedBlockPayload(Span<byte> data, uint encodedKeySelector)
        {
            byte[] initialStream;
            byte lowMask;
            StreamSubstitution[] lowRules;
            byte highMask;
            StreamSubstitution[] highRules;

            switch (encodedKeySelector)
            {
                case 0xB0C1DD0B:
                    initialStream = SelectorB0C1DD0BTemplate;
                    lowMask = 0xF6;
                    lowRules = SelectorB0C1DD0BLowRules;
                    highMask = 0xF7;
                    highRules = SelectorB0C1DD0BHighRules;
                    break;
                case 0xB0C9DD0B:
                    initialStream = SelectorB0C9DD0BTemplate;
                    lowMask = 0x03;
                    lowRules = SelectorB0C9DD0BLowRules;
                    highMask = 0x39;
                    highRules = SelectorB0C9DD0BHighRules;
                    break;
                default:
                    return false;
            }

            Span<byte> stream = stackalloc byte[16];
            initialStream.CopyTo(stream);
            Span<byte> products = stackalloc byte[4];

            for (var offset = 0; offset < data.Length; offset += 16)
            {
                var blockCounter = (uint)(offset / 16);
                UpdateEmbeddedStream(stream, (byte)blockCounter, lowMask, lowRules, products);
                UpdateEmbeddedStream(stream, (byte)(blockCounter >> 8), highMask, highRules, products);

                var count = Math.Min(16, data.Length - offset);
                for (var i = 0; i < count; i++)
                {
                    data[offset + i] ^= stream[i];
                }
            }

            return true;
        }

        private static void UpdateEmbeddedStream(
            Span<byte> stream,
            byte counterByte,
            byte counterMask,
            StreamSubstitution[] rules,
            Span<byte> products)
        {
            var sBox = CryptoHelper.VFSAESSBox;
            var value = sBox[counterByte ^ counterMask];
            var doubled = XTime(value);
            products[0] = 0;
            products[1] = value;
            products[2] = doubled;
            products[3] = (byte)(doubled ^ value);

            foreach (var rule in rules)
            {
                stream[rule.Position] = (byte)(sBox[products[rule.Multiplier] ^ rule.IndexMask] ^ rule.OutputMask);
            }
        }

        private static byte[] ExpandTwoRounds(ReadOnlySpan<byte> key)
        {
            var roundKeys = new byte[48];
            key.CopyTo(roundKeys);
            byte roundConstant = 1;
            Span<byte> temporary = stackalloc byte[4];

            for (var word = 4; word < 12; word++)
            {
                var sourceOffset = (word - 1) * 4;
                temporary[0] = roundKeys[sourceOffset];
                temporary[1] = roundKeys[sourceOffset + 1];
                temporary[2] = roundKeys[sourceOffset + 2];
                temporary[3] = roundKeys[sourceOffset + 3];

                if (word % 4 == 0)
                {
                    var first = temporary[0];
                    temporary[0] = CryptoHelper.VFSAESSBox[temporary[1]];
                    temporary[1] = CryptoHelper.VFSAESSBox[temporary[2]];
                    temporary[2] = CryptoHelper.VFSAESSBox[temporary[3]];
                    temporary[3] = CryptoHelper.VFSAESSBox[first];
                    temporary[0] ^= roundConstant;
                    roundConstant = XTime(roundConstant);
                }

                var destinationOffset = word * 4;
                var previousOffset = (word - 4) * 4;
                for (var i = 0; i < 4; i++)
                {
                    roundKeys[destinationOffset + i] = (byte)(roundKeys[previousOffset + i] ^ temporary[i]);
                }
            }

            return roundKeys;
        }

        private static void EncryptTwoRounds(ReadOnlySpan<byte> input, ReadOnlySpan<byte> roundKeys, Span<byte> output)
        {
            Span<byte> state = stackalloc byte[16];
            Span<byte> shifted = stackalloc byte[16];

            for (var i = 0; i < 16; i++)
            {
                state[i] = (byte)(input[i] ^ roundKeys[i]);
            }

            for (var round = 1; round <= 2; round++)
            {
                for (var column = 0; column < 4; column++)
                {
                    for (var row = 0; row < 4; row++)
                    {
                        shifted[column * 4 + row] = CryptoHelper.VFSAESSBox[state[((column + row) & 3) * 4 + row]];
                    }
                }

                if (round == 1)
                {
                    for (var column = 0; column < 4; column++)
                    {
                        var index = column * 4;
                        var a = shifted[index];
                        var b = shifted[index + 1];
                        var c = shifted[index + 2];
                        var d = shifted[index + 3];
                        var total = (byte)(a ^ b ^ c ^ d);
                        state[index] = (byte)(a ^ total ^ XTime((byte)(a ^ b)));
                        state[index + 1] = (byte)(b ^ total ^ XTime((byte)(b ^ c)));
                        state[index + 2] = (byte)(c ^ total ^ XTime((byte)(c ^ d)));
                        state[index + 3] = (byte)(d ^ total ^ XTime((byte)(d ^ a)));
                    }
                }
                else
                {
                    shifted.CopyTo(state);
                }

                var roundKeyOffset = round * 16;
                for (var i = 0; i < 16; i++)
                {
                    state[i] ^= roundKeys[roundKeyOffset + i];
                }
            }

            state.CopyTo(output);
        }

        private static byte XTime(byte value)
        {
            return (byte)(((value & 0x80) != 0) ? (value << 1) ^ 0x1B : value << 1);
        }
    }
}
