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
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" \t\r\n\u200e\u200f\u200b\ufeff")]
    [InlineData("\U000E0001")]
    public void EmptyThumbprintHonorsAutomaticSelection(string? input)
    {
        Assert.Null(ServerEnvironment.NormalizeClientCertificateThumbprint(input));
        Assert.False(ServerEnvironment.SelfHosted("vault.example.com", clientCertificateThumbprint: input).UsesClientCertificate);
        var env = ServerEnvironment.SelfHosted("vault.example.com", clientCertificateThumbprint: input, useAutomaticClientCertificate: true);
        Assert.Null(env.ClientCertificateThumbprint);
        Assert.True(env.UseAutomaticClientCertificate);
    }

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
        const string pasted = "\u200e0011 2233 4455 6677 8899 aabb\u200bccdd eeff 0011 2233";
        var env = ServerEnvironment.SelfHosted("vault.example.com", clientCertificateThumbprint: pasted,
            useAutomaticClientCertificate: true);
        var account = new AccountState { Environment = env };
        var restored = JsonSerializer.Deserialize<AccountState>(JsonSerializer.Serialize(account));

        Assert.Equal(Thumbprint, env.ClientCertificateThumbprint);
        Assert.Equal(env.ClientCertificateThumbprint, ServerEnvironment.NormalizeClientCertificateThumbprint(pasted));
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

    [Theory]
    [InlineData("https://vault.example.com/identity?tenant=1")]
    [InlineData("https://vault.example.com/identity#fragment")]
    [InlineData("https://user@vault.example.com/identity")]
    public void RejectsClientCertificateEndpointsThatCannotBeUsedAsApiPrefixes(string endpoint)
    {
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("vault.example.com", identityUrl: endpoint,
            clientCertificateThumbprint: Thumbprint));
        Assert.Throws<ArgumentException>(() => ServerEnvironment.SelfHosted("vault.example.com", apiUrl: endpoint,
            useAutomaticClientCertificate: true));
    }

    [Fact]
    public void AllowsHttpsClientCertificateEndpointsWithPathPrefixes()
    {
        var env = ServerEnvironment.SelfHosted("https://vault.example.com:8443/vault",
            identityUrl: "https://identity.example.com:8443/custom/", clientCertificateThumbprint: Thumbprint);
        Assert.Equal("https://identity.example.com:8443/custom", env.IdentityUrl);
        Assert.Equal("https://vault.example.com:8443/vault/api", env.ApiUrl);
    }
}
