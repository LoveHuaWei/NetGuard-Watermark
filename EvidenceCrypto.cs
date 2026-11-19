// ============================================================================
// NetGuard cross-runtime evidence crypto (EvidenceCrypto.cs)
//
// Pure BCL implementation of the legacy ScreenVault wire format:
//   [0..4]  ASCII "NGSV1"
//   [5..20] 16-byte IV (generated only when Encrypt receives iv == null)
//   [21..]  AES-256-CBC(GZip(plain)), PKCS7 padding
//
// Keep this file free of bitmap, Drawing, WinForms, path and export concerns so
// the same source can be linked into the Windows .NET 3.5 Guard and net8 client.
// ============================================================================

using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace NetGuard.Guard
{
    public static class EvidenceCrypto
    {
        private const string Magic = "NGSV1";

        /// <summary>Derives the legacy evidence key: SHA256(UTF8(material)).</summary>
        public static byte[] DeriveKey(string material)
        {
            using (SHA256 sha = SHA256.Create())
                return sha.ComputeHash(Encoding.UTF8.GetBytes(material));
        }

        /// <summary>Compresses and encrypts plaintext into the legacy NGSV1 envelope.</summary>
        public static byte[] Encrypt(byte[] plain, byte[] key, byte[] iv)
        {
            byte[] zipped;
            using (MemoryStream zs = new MemoryStream())
            {
                using (GZipStream gz = new GZipStream(zs, CompressionMode.Compress, true))
                {
                    gz.Write(plain, 0, plain.Length);
                }
                zipped = zs.ToArray();
            }

            using (RijndaelManaged aes = new RijndaelManaged())
            {
                aes.KeySize = 256;
                aes.BlockSize = 128;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key;
                if (iv == null) aes.GenerateIV();
                else aes.IV = iv;
                using (ICryptoTransform enc = aes.CreateEncryptor())
                {
                    byte[] cipher = enc.TransformFinalBlock(zipped, 0, zipped.Length);
                    byte[] outb = new byte[21 + cipher.Length];
                    Encoding.ASCII.GetBytes(Magic).CopyTo(outb, 0);
                    Array.Copy(aes.IV, 0, outb, 5, 16);
                    Array.Copy(cipher, 0, outb, 21, cipher.Length);
                    return outb;
                }
            }
        }

        /// <summary>
        /// Decrypts an NGSV1 envelope. Explicit format errors retain the legacy text;
        /// all other failures return null and surface Exception.Message unchanged.
        /// </summary>
        public static byte[] Decrypt(byte[] blob, byte[] key, out string error)
        {
            error = "";
            try
            {
                if (blob.Length < 22) { error = "file too small, not a .ngs vault file"; return null; }
                if (Encoding.ASCII.GetString(blob, 0, 5) != Magic) { error = "bad magic, not NGSV1 format"; return null; }
                byte[] iv = new byte[16];
                Array.Copy(blob, 5, iv, 0, 16);
                byte[] cipher = new byte[blob.Length - 21];
                Array.Copy(blob, 21, cipher, 0, cipher.Length);

                byte[] zipped;
                using (RijndaelManaged aes = new RijndaelManaged())
                {
                    aes.KeySize = 256;
                    aes.BlockSize = 128;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = key;
                    aes.IV = iv;
                    using (ICryptoTransform dec = aes.CreateDecryptor())
                        zipped = dec.TransformFinalBlock(cipher, 0, cipher.Length);
                }

                using (MemoryStream zs = new MemoryStream(zipped))
                using (GZipStream gz = new GZipStream(zs, CompressionMode.Decompress))
                using (MemoryStream outMs = new MemoryStream())
                {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = gz.Read(buf, 0, buf.Length)) > 0) outMs.Write(buf, 0, n);
                    return outMs.ToArray();
                }
            }
            catch (Exception ex) { error = ex.Message; return null; }
        }
    }
}
