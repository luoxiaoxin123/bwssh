using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using BwSshAgent.Core.Bitwarden;
using BwSshAgent.Core.Security;

namespace BwSshAgent.Core.Tests;

public class ClientCertificateTests
{
    private const string Thumbprint = "00112233445566778899AABBCCDDEEFF00112233";

    [Theory]
    [InlineData("1.3.6.1.5.5.7.3.2", X509KeyUsageFlags.DigitalSignature, true)]
    [InlineData("1.3.6.1.5.5.7.3.1", X509KeyUsageFlags.DigitalSignature, false)]
    [InlineData("1.3.6.1.5.5.7.3.2", X509KeyUsageFlags.KeyEncipherment, false)]
    public void PickerFiltersCertificatesByClientAuthenticationUsage(string eku, X509KeyUsageFlags keyUsage, bool expected)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=bwssh test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new(eku) }, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, true));
        var now = DateTimeOffset.Now;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);

        Assert.Equal(expected, ClientCertificateStore.IsEligible(certificate, now.LocalDateTime));
        Assert.False(ClientCertificateStore.IsEligible(publicOnly, now.LocalDateTime));
        Assert.False(ClientCertificateStore.IsEligible(certificate, now.AddDays(2).LocalDateTime));
    }

    [Fact]
    public void AccountRoundTripRetainsNormalizedThumbprint()
    {
        var env = ServerEnvironment.SelfHosted("vault.example.com", clientCertificateThumbprint:
            "\u200e0011 2233 4455 6677 8899 aabb ccdd eeff 0011 2233", useAutomaticClientCertificate: true);
        var account = new AccountState { Environment = env };
        var restored = JsonSerializer.Deserialize<AccountState>(JsonSerializer.Serialize(account));

        Assert.Equal(Thumbprint, env.ClientCertificateThumbprint);
        Assert.False(env.UseAutomaticClientCertificate);
        Assert.Equal(env, restored!.Environment);
        Assert.Null(JsonSerializer.Deserialize<AccountState>("{}")!.Environment.ClientCertificateThumbprint);
    }

    [Fact]
    public void AccountRoundTripRetainsAutomaticSelection()
    {
        var env = ServerEnvironment.SelfHosted("vault.example.com", useAutomaticClientCertificate: true);
        var account = new AccountState { Environment = env };
        var restored = JsonSerializer.Deserialize<AccountState>(JsonSerializer.Serialize(account));

        Assert.True(restored!.Environment.UseAutomaticClientCertificate);
        Assert.Null(restored.Environment.ClientCertificateThumbprint);
        Assert.False(JsonSerializer.Deserialize<AccountState>("{}")!.Environment.UseAutomaticClientCertificate);
    }

    [Fact]
    public void RejectsInvalidThumbprintAndUnencryptedIdentityOrApi()
    {
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("vault.example.com", clientCertificateThumbprint: "invalid"));
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("vault.example.com", "http://identity.example.com",
            clientCertificateThumbprint: Thumbprint));
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("vault.example.com", apiUrl: "http://api.example.com",
            clientCertificateThumbprint: Thumbprint));
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("http://vault.example.com", useAutomaticClientCertificate: true));
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("vault.example.com", apiUrl: "ftp://api.example.com",
            useAutomaticClientCertificate: true));
    }

    [Fact]
    public async Task MissingCertificateFailsBeforeMakingARequest()
    {
        var env = ServerEnvironment.SelfHosted("vault.example.com", clientCertificateThumbprint: Thumbprint);
        using var api = new BitwardenApi();
        var error = await Assert.ThrowsAsync<BitwardenApiException>(() =>
            api.GetSyncJsonAsync(env, "token", TestContext.Current.CancellationToken));
        Assert.Null(error.Status);
    }
}
