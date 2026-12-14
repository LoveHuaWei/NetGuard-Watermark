// Build-time SHA-256 manifest generator for NetGuardClientSetup.exe.
// This file is compiled only into the temporary build helper, never shipped
// inside the installer. Paths and hash coverage come from PayloadLayout.

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace NetGuard.SingleFile
{
    public static class ManifestBuilderMain
    {
        public static int Main(string[] args)
        {
            if (args == null || args.Length != 2)
            {
                Console.Error.WriteLine("usage: manifest-builder <payload-directory> <output-manifest>");
                return 2;
            }
            try
            {
                string root = Path.GetFullPath(args[0]);
                string output = Path.GetFullPath(args[1]);
                if (File.Exists(Path.Combine(root, "bin\\_names.cmd")))
                    throw new InvalidDataException("bin\\_names.cmd found: renamed builds must use the folder package");
                StringBuilder manifest = new StringBuilder();
                for (int i = 0; i < PayloadLayout.ExpectedPaths.Length; i++)
                {
                    string relative = PayloadLayout.ExpectedPaths[i];
                    string path = Path.Combine(root, relative.Replace('/', '\\'));
                    if (!File.Exists(path)) throw new FileNotFoundException("required payload file is missing", relative);
                    string hash;
                    using (FileStream input = File.OpenRead(path))
                    using (SHA256Managed sha = new SHA256Managed())
                        hash = PayloadHash.Hex(sha.ComputeHash(input));
                    manifest.Append(hash).Append("  ").Append(relative).Append("\n");
                }
                string parent = Path.GetDirectoryName(output);
                if (!Directory.Exists(parent)) Directory.CreateDirectory(parent);
                File.WriteAllText(output, manifest.ToString(), new UTF8Encoding(false));
                Console.WriteLine("payload.sha256: " + PayloadLayout.ExpectedPaths.Length + " SHA256 entries");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("manifest generation failed: " + ex.Message);
                return 1;
            }
        }
    }
}
