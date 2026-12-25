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

    private sealed class TrackingHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        public int RequestCount;
        public bool Disposed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Disposed)
            {
                throw new ObjectDisposedException(nameof(TrackingHandler));
            }
            Interlocked.Increment(ref RequestCount);
            return send(request, cancellationToken);
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    private static X509Certificate2 CreateTestCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=bwssh cache test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var now = DateTimeOffset.UtcNow;
        return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }

    private static bool IsCertificateDisposed(X509Certificate2 certificate)
    {
        try
        {
            _ = certificate.Thumbprint;
            return false;
        }
        catch (CryptographicException)
        {
            return true;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
    }

    [Fact]
    public async Task ClientCertificateCacheReusesSameConfigAndDisposesOnSwitch()
    {
        const string thumbA = "00112233445566778899AABBCCDDEEFF00112233";
        const string thumbB = "FFEEDDCCBBAA99887766554433221100FFEEDDCC";
        var created = new List<(TrackingHandler Handler, X509Certificate2? Cert)>();

        using var defaultHandler = new TrackingHandler((_, _) =>
            Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("{}") }));
        using var api = new BitwardenApi(defaultHandler, env =>
        {
            var handler = new TrackingHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("{}") }));
            var cert = env.ClientCertificateThumbprint != null ? CreateTestCertificate() : null;
            created.Add((handler, cert));
            return (handler, cert);
        });

        var envA1 = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: thumbA);
        var envA2 = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: thumbA.ToLowerInvariant());
        var envB = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: thumbB);
        var envAuto = ServerEnvironment.SelfHosted("https://vault.example.com", useAutomaticClientCertificate: true);
        var envPlain = ServerEnvironment.SelfHosted("https://vault.example.com");

        var ct = TestContext.Current.CancellationToken;
        Assert.Equal("{}", await api.GetSyncJsonAsync(envA1, "t", ct));
        Assert.Equal("{}", await api.GetSyncJsonAsync(envA2, "t", ct));
        Assert.Single(created);
        Assert.Equal(2, created[0].Handler.RequestCount);
        Assert.False(created[0].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[0].Cert!));

        // Switching thumbprint disposes the old client and certificate immediately when idle.
        Assert.Equal("{}", await api.GetSyncJsonAsync(envB, "t", ct));
        Assert.Equal(2, created.Count);
        Assert.True(created[0].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[0].Cert!));
        Assert.False(created[1].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[1].Cert!));

        // Switching to automatic selection disposes thumbprint B's client and certificate.
        Assert.Equal("{}", await api.GetSyncJsonAsync(envAuto, "t", ct));
        Assert.Equal(3, created.Count);
        Assert.True(created[1].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[1].Cert!));
        Assert.False(created[2].Handler.Disposed);

        // Switching to non-mTLS disposes automatic mTLS client.
        Assert.Equal("{}", await api.GetSyncJsonAsync(envPlain, "t", ct));
        Assert.True(created[2].Handler.Disposed);
        Assert.Equal(1, defaultHandler.RequestCount);
    }

    [Fact]
    public async Task ClientCertificateCacheReloadsAfterClearAndDefersDisposalWhileInFlight()
    {
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowFirstFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var created = new List<(TrackingHandler Handler, X509Certificate2 Cert)>();

        using var api = new BitwardenApi(null, _ =>
        {
            var index = created.Count;
            var cert = CreateTestCertificate();
            var handler = new TrackingHandler(async (_, ct) =>
            {
                if (index == 0)
                {
                    firstEntered.TrySetResult();
                    await allowFirstFinish.Task.WaitAsync(ct);
                    // Certificate must still be alive while the request is finishing.
                    Assert.False(IsCertificateDisposed(cert));
                }
                return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("{}") };
            });
            created.Add((handler, cert));
            return (handler, cert);
        });

        var env = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: Thumbprint);
        var ct = TestContext.Current.CancellationToken;

        var inFlight = api.GetSyncJsonAsync(env, "t1", ct);
        await firstEntered.Task.WaitAsync(ct);

        // Clearing cache (e.g. re-login or logout) must NOT dispose the active client/cert prematurely.
        api.ClearCertificateClients();
        Assert.False(created[0].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[0].Cert));

        // A new request with the same thumbprint reloads a fresh certificate & client.
        Assert.Equal("{}", await api.GetSyncJsonAsync(env, "t2", ct));
        Assert.Equal(2, created.Count);
        Assert.False(created[0].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[0].Cert));
        Assert.False(created[1].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[1].Cert));

        // Once the in-flight request completes, the retired client and certificate are disposed.
        allowFirstFinish.TrySetResult();
        Assert.Equal("{}", await inFlight);
        Assert.True(created[0].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[0].Cert));
        Assert.False(created[1].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[1].Cert));

        // Clearing cache when idle disposes immediately.
        api.ClearCertificateClients();
        Assert.True(created[1].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[1].Cert));
    }

    [Fact]
    public async Task ClientCertificateCacheSwitchDefersDisposalUntilInFlightRequestCompletes()
    {
        const string thumbA = "00112233445566778899AABBCCDDEEFF00112233";
        const string thumbB = "FFEEDDCCBBAA99887766554433221100FFEEDDCC";
        var firstEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowFirstFinish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var created = new List<(TrackingHandler Handler, X509Certificate2 Cert)>();

        using var api = new BitwardenApi(null, env =>
        {
            var isA = env.ClientCertificateThumbprint == thumbA;
            var cert = CreateTestCertificate();
            var handler = new TrackingHandler(async (_, ct) =>
            {
                if (isA)
                {
                    firstEntered.TrySetResult();
                    await allowFirstFinish.Task.WaitAsync(ct);
                    Assert.False(IsCertificateDisposed(cert));
                }
                return new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("{}") };
            });
            created.Add((handler, cert));
            return (handler, cert);
        });

        var envA = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: thumbA);
        var envB = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: thumbB);
        var ct = TestContext.Current.CancellationToken;

        var requestA = api.GetSyncJsonAsync(envA, "t", ct);
        await firstEntered.Task.WaitAsync(ct);

        // Switch to cert B while request A is still in flight.
        Assert.Equal("{}", await api.GetSyncJsonAsync(envB, "t", ct));
        Assert.Equal(2, created.Count);
        Assert.False(created[0].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[0].Cert));

        allowFirstFinish.TrySetResult();
        Assert.Equal("{}", await requestA);
        Assert.True(created[0].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[0].Cert));
        Assert.False(created[1].Handler.Disposed);
        Assert.False(IsCertificateDisposed(created[1].Cert));
    }

    [Fact]
    public async Task AccountManagerBeginReloginAndLogoutClearCertificateCache()
    {
        TestEnv.ResetAppData();
        var created = new List<(TrackingHandler Handler, X509Certificate2 Cert)>();
        using var api = new BitwardenApi(null, _ =>
        {
            var cert = CreateTestCertificate();
            var handler = new TrackingHandler((_, _) =>
                Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent("{}") }));
            created.Add((handler, cert));
            return (handler, cert);
        });

        var session = new VaultSession();
        session.Initialize();
        using var manager = new AccountManager(session, api);
        var env = ServerEnvironment.SelfHosted("https://vault.example.com", clientCertificateThumbprint: Thumbprint);
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal("{}", await api.GetSyncJsonAsync(env, "t1", ct));
        Assert.Single(created);
        Assert.False(created[0].Handler.Disposed);

        // Re-login clears cache so system certificate is reloaded on the next request.
        manager.BeginRelogin();
        Assert.True(created[0].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[0].Cert));

        Assert.Equal("{}", await api.GetSyncJsonAsync(env, "t2", ct));
        Assert.Equal(2, created.Count);
        Assert.False(created[1].Handler.Disposed);
        manager.EndRelogin();

        // Logout clears and disposes the cached client and certificate.
        manager.Logout();
        Assert.True(created[1].Handler.Disposed);
        Assert.True(IsCertificateDisposed(created[1].Cert));
    }
}
