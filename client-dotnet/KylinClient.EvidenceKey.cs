using NetGuard.Guard;

public static class KylinEvidenceKeys
{
    public static string VaultKeyMaterial()
    {
        return (KylinBakedConfig.UninstallKeyHash == null ? "" : KylinBakedConfig.UninstallKeyHash)
            + "|NetGuardScreenVault|v1";
    }

    public static byte[] VaultKey()
    {
        return EvidenceCrypto.DeriveKey(VaultKeyMaterial());
    }
}
