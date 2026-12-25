using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace BwSshAgent.Core.Bitwarden;

public sealed record ClientCertificateInfo(string Subject, string Issuer, string Thumbprint, DateTime Expires);

public static class ClientCertificateStore
{
    private const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
    private const string AnyExtendedKeyUsage = "2.5.29.37.0";

    public static IReadOnlyList<ClientCertificateInfo> List() => Read(certificates => certificates
        .Select(c => new ClientCertificateInfo(c.GetNameInfo(X509NameType.SimpleName, false),
            c.GetNameInfo(X509NameType.SimpleName, true), c.Thumbprint, c.NotAfter))
        .OrderBy(c => c.Subject, StringComparer.CurrentCultureIgnoreCase)
        .ThenByDescending(c => c.Expires)
        .ToArray());

    internal static X509Certificate2 Load(string thumbprint) => Read(certificates =>
    {
        var certificate = certificates.FirstOrDefault(c => string.Equals(c.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase));
        return certificate != null ? new X509Certificate2(certificate) :
            throw new BitwardenApiException(L.T("当前用户的个人证书库中没有与指纹匹配的可用客户端证书。",
                "No eligible client certificate matches the thumbprint in Current User → Personal."));
    });

    internal static bool IsEligible(X509Certificate2 certificate, DateTime now) =>
        certificate.HasPrivateKey && certificate.NotBefore <= now && now <= certificate.NotAfter &&
        certificate.Extensions.OfType<X509KeyUsageExtension>()
            .All(usage => usage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature)) &&
        certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
            .All(usage => usage.EnhancedKeyUsages.Cast<Oid>()
                .Any(oid => oid.Value is ClientAuthentication or AnyExtendedKeyUsage));

    private static T Read<T>(Func<IEnumerable<X509Certificate2>, T> read)
    {
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            var certificates = store.Certificates;
            try
            {
                var now = DateTime.Now;
                return read(certificates.Cast<X509Certificate2>().Where(c => IsEligible(c, now)));
            }
            finally
            {
                foreach (var certificate in certificates)
                {
                    certificate.Dispose();
                }
            }
        }
        catch (CryptographicException ex)
        {
            throw new BitwardenApiException(L.T($"无法读取当前用户证书库：{ex.Message}",
                $"Could not read the current user's certificate store: {ex.Message}"));
        }
    }
}
