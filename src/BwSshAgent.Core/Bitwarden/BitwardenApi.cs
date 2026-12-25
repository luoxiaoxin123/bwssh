using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BwSshAgent.Core.Crypto;

namespace BwSshAgent.Core.Bitwarden;

public sealed class BitwardenApiException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

public sealed record PreloginResult(KdfConfig Kdf, string Salt);

public sealed record TokenResult(
    string AccessToken,
    DateTimeOffset ExpiresAt,
    string? RefreshToken,
    string? TwoFactorRememberToken,
    string? EncUserKey);

public enum TwoFactorProvider
{
    Authenticator = 0,
    Email = 1,
    Duo = 2,
    YubiKey = 3,
    U2f = 4,
    Remember = 5,
    OrganizationDuo = 6,
    WebAuthn = 7,
}

public abstract record TokenOutcome
{
    public sealed record Success(TokenResult Token) : TokenOutcome;
    public sealed record TwoFactorRequired(IReadOnlyList<TwoFactorProvider> Providers, string? EmailHint, string? SsoEmail2FaSessionToken) : TokenOutcome;
    public sealed record NewDeviceVerificationRequired : TokenOutcome;
    public sealed record Failed(string Message) : TokenOutcome;
}

/// <summary>Minimal Bitwarden identity + API client (read-only).</summary>
public sealed class BitwardenApi : IDisposable
{
    public const string ClientName = "desktop";
    public const string ClientVersion = "2026.9.1";
    public const string DeviceType = "6"; // WindowsDesktop

    private sealed record ClientCertificateKey(
        string IdentityUrl,
        string ApiUrl,
        string? Thumbprint,
        bool Automatic)
    {
        public static ClientCertificateKey From(ServerEnvironment env) => new(
            env.IdentityUrl,
            env.ApiUrl,
            ServerEnvironment.NormalizeClientCertificateThumbprint(env.ClientCertificateThumbprint),
            env.UseAutomaticClientCertificate);
    }

    private sealed class CertificateClientEntry(ClientCertificateKey key, HttpClient client, X509Certificate2? certificate)
    {
        private readonly Lock _lock = new();
        private int _activeRequests;
        private bool _retired;
        private bool _disposed;

        public ClientCertificateKey Key { get; } = key;
        public HttpClient Client { get; } = client;
        public X509Certificate2? Certificate { get; } = certificate;

        public bool TryAddRef()
        {
            lock (_lock)
            {
                if (_retired || _disposed)
                {
                    return false;
                }
                _activeRequests++;
                return true;
            }
        }

        public void AddInitialRef(bool retired = false)
        {
            lock (_lock)
            {
                _activeRequests = 1;
                _retired = retired;
            }
        }

        public void ReleaseRef()
        {
            bool shouldDispose;
            lock (_lock)
            {
                _activeRequests--;
                shouldDispose = _retired && _activeRequests == 0 && !_disposed;
                if (shouldDispose)
                {
                    _disposed = true;
                }
            }
            if (shouldDispose)
            {
                DisposeResources();
            }
        }

        public void Retire()
        {
            bool shouldDispose;
            lock (_lock)
            {
                _retired = true;
                shouldDispose = _activeRequests == 0 && !_disposed;
                if (shouldDispose)
                {
                    _disposed = true;
                }
            }
            if (shouldDispose)
            {
                DisposeResources();
            }
        }

        private void DisposeResources()
        {
            Client.Dispose();
            Certificate?.Dispose();
        }
    }

    private readonly struct ClientLease(HttpClient client, CertificateClientEntry? entry = null) : IDisposable
    {
        public HttpClient Client { get; } = client;

        public void Dispose() => entry?.ReleaseRef();
    }

    private readonly HttpClient _http;
    private readonly Func<ServerEnvironment, (HttpMessageHandler Handler, X509Certificate2? Certificate)> _certificateHandlerFactory;
    private readonly Lock _clientGate = new();
    private CertificateClientEntry? _certificateClient;
    private long _certificateEpoch;
    private bool _disposed;

    public BitwardenApi(HttpMessageHandler? handler = null)
        : this(handler, CreateCertificateHandler)
    {
    }

    internal BitwardenApi(
        HttpMessageHandler? handler,
        Func<ServerEnvironment, (HttpMessageHandler Handler, X509Certificate2? Certificate)>? certificateHandlerFactory)
    {
        _http = CreateClient(handler);
        _certificateHandlerFactory = certificateHandlerFactory ?? CreateCertificateHandler;
    }

    private static HttpClient CreateClient(HttpMessageHandler? handler)
    {
        var client = handler == null ? new HttpClient() : new HttpClient(handler);
        client.Timeout = TimeSpan.FromSeconds(60);
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        client.DefaultRequestHeaders.Add("Device-Type", DeviceType);
        client.DefaultRequestHeaders.Add("Bitwarden-Client-Name", ClientName);
        client.DefaultRequestHeaders.Add("Bitwarden-Client-Version", ClientVersion);
        return client;
    }

    private static (HttpMessageHandler Handler, X509Certificate2? Certificate) CreateCertificateHandler(ServerEnvironment env)
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        X509Certificate2? certificate = null;
        try
        {
            if (env.ClientCertificateThumbprint is { Length: > 0 } thumbprint)
            {
                certificate = ClientCertificateStore.Load(thumbprint);
                handler.ClientCertificates.Add(certificate);
            }
            else
            {
                handler.ClientCertificateOptions = ClientCertificateOption.Automatic;
            }
            return (handler, certificate);
        }
        catch
        {
            handler.Dispose();
            certificate?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Drops any cached mTLS client so subsequent requests reload certificates from the OS store.
    /// In-flight requests keep using their leased client and dispose it once finished.
    /// </summary>
    public void ClearCertificateClients()
    {
        CertificateClientEntry? old;
        lock (_clientGate)
        {
            _certificateEpoch++;
            old = _certificateClient;
            _certificateClient = null;
        }
        old?.Retire();
    }

    private ClientLease AcquireClient(ServerEnvironment env)
    {
        if (!env.UsesClientCertificate)
        {
            CertificateClientEntry? stale = null;
            lock (_clientGate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_certificateClient != null)
                {
                    _certificateEpoch++;
                    stale = _certificateClient;
                    _certificateClient = null;
                }
            }
            stale?.Retire();
            return new ClientLease(_http);
        }

        if (env.Kind != ServerKind.SelfHosted || !env.UsesHttpsForBitwarden)
        {
            throw new BitwardenApiException(L.T("客户端证书仅用于自托管 HTTPS 服务。", "Client certificates require self-hosted HTTPS endpoints."));
        }

        var key = ClientCertificateKey.From(env);
        long epoch;
        lock (_clientGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_certificateClient != null && _certificateClient.Key == key && _certificateClient.TryAddRef())
            {
                return new ClientLease(_certificateClient.Client, _certificateClient);
            }
            epoch = _certificateEpoch;
        }

        var (handler, certificate) = _certificateHandlerFactory(env);
        HttpClient client;
        try
        {
            client = CreateClient(handler);
        }
        catch
        {
            handler.Dispose();
            certificate?.Dispose();
            throw;
        }

        var created = new CertificateClientEntry(key, client, certificate);
        CertificateClientEntry? toRetire = null;
        CertificateClientEntry? active = null;
        var disposed = false;

        lock (_clientGate)
        {
            if (_disposed)
            {
                disposed = true;
                toRetire = created;
            }
            else if (_certificateClient != null && _certificateClient.Key == key && _certificateClient.TryAddRef())
            {
                active = _certificateClient;
                toRetire = created;
            }
            else if (_certificateEpoch != epoch)
            {
                // Cache was cleared or switched while loading; use only for this request without caching.
                created.AddInitialRef(retired: true);
                active = created;
            }
            else
            {
                toRetire = _certificateClient;
                created.AddInitialRef();
                _certificateClient = created;
                active = created;
                _certificateEpoch++;
            }
        }

        toRetire?.Retire();
        if (disposed)
        {
            throw new ObjectDisposedException(nameof(BitwardenApi));
        }
        return new ClientLease(active!.Client, active);
    }

    public async Task<PreloginResult> PreloginAsync(ServerEnvironment env, string email, CancellationToken ct = default)
    {
        var body = JsonContent(new JsonObject { ["email"] = email });
        using var lease = AcquireClient(env);
        var client = lease.Client;
        using var response = await client.PostAsync(env.IdentityUrl + "/accounts/prelogin/password", body, ct);
        if (response.IsSuccessStatusCode)
        {
            var json = await ReadJsonAsync(response, ct);
            var settings = J.Get(json, "KdfSettings");
            var salt = J.Str(json, "Salt");
            if (settings != null)
            {
                return new PreloginResult(ParseKdf(settings, "KdfType", "Iterations", "Memory", "Parallelism"),
                    string.IsNullOrEmpty(salt) ? KeyDerivation.NormalizeEmailSalt(email) : salt);
            }
        }
        else if (response.StatusCode is not (HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed))
        {
            throw await ErrorAsync(response, ct);
        }

        // Older servers and Vaultwarden.
        body = JsonContent(new JsonObject { ["email"] = email });
        using var legacy = await client.PostAsync(env.IdentityUrl + "/accounts/prelogin", body, ct);
        if (!legacy.IsSuccessStatusCode)
        {
            throw await ErrorAsync(legacy, ct);
        }
        var legacyJson = await ReadJsonAsync(legacy, ct);
        return new PreloginResult(ParseKdf(legacyJson, "Kdf", "KdfIterations", "KdfMemory", "KdfParallelism"), KeyDerivation.NormalizeEmailSalt(email));
    }

    public static KdfConfig ParseKdf(JsonNode? node, string typeName, string iterName, string memName, string parName)
    {
        var type = J.Int(node, typeName) ?? 0;
        var iterations = J.Int(node, iterName) ?? throw new BitwardenApiException(L.T("服务器未返回 KDF 参数。", "The server did not return KDF parameters."));
        return new KdfConfig((KdfType)type, iterations, J.Int(node, memName), J.Int(node, parName));
    }

    public Task<TokenOutcome> PasswordTokenAsync(ServerEnvironment env, string email, string passwordHash, string deviceId,
        TwoFactorProvider? provider, string? twoFactorToken, bool remember, string? newDeviceOtp, CancellationToken ct = default)
    {
        var form = BaseForm(deviceId);
        form["grant_type"] = "password";
        form["username"] = email;
        form["password"] = passwordHash;
        form["scope"] = "api offline_access";
        form["client_id"] = ClientName;
        AddTwoFactor(form, provider, twoFactorToken, remember);
        if (!string.IsNullOrEmpty(newDeviceOtp))
        {
            form["newDeviceOtp"] = newDeviceOtp;
        }
        var authEmail = Convert.ToBase64String(Encoding.UTF8.GetBytes(email)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return TokenAsync(env, form, authEmail, ct);
    }

    public Task<TokenOutcome> ApiKeyTokenAsync(ServerEnvironment env, string clientId, string clientSecret, string deviceId, CancellationToken ct = default)
    {
        var form = BaseForm(deviceId);
        form["grant_type"] = "client_credentials";
        form["scope"] = "api";
        form["client_id"] = clientId;
        form["client_secret"] = clientSecret;
        return TokenAsync(env, form, null, ct);
    }

    public async Task<TokenResult> RefreshAsync(ServerEnvironment env, string refreshToken, CancellationToken ct = default)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = ClientName,
            ["refresh_token"] = refreshToken,
        };
        var outcome = await TokenAsync(env, form, null, ct);
        return outcome switch
        {
            TokenOutcome.Success s => s.Token with { RefreshToken = s.Token.RefreshToken ?? refreshToken },
            TokenOutcome.Failed f => throw new BitwardenApiException(f.Message, HttpStatusCode.Unauthorized),
            _ => throw new BitwardenApiException(L.T("刷新登录令牌失败，请重新登录。", "Could not refresh the session, please sign in again."), HttpStatusCode.Unauthorized),
        };
    }

    public async Task SendEmailLoginCodeAsync(ServerEnvironment env, string email, string passwordHash, string deviceId, string? ssoSessionToken, CancellationToken ct = default)
    {
        var body = new JsonObject
        {
            ["email"] = email,
            ["masterPasswordHash"] = passwordHash,
            ["deviceIdentifier"] = deviceId,
        };
        if (ssoSessionToken != null)
        {
            body["ssoEmail2FaSessionToken"] = ssoSessionToken;
        }
        using var lease = AcquireClient(env);
        using var response = await lease.Client.PostAsync(env.ApiUrl + "/two-factor/send-email-login", JsonContent(body), ct);
        if (!response.IsSuccessStatusCode)
        {
            throw await ErrorAsync(response, ct);
        }
    }

    public async Task<string> GetSyncJsonAsync(ServerEnvironment env, string accessToken, CancellationToken ct = default)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, env.ApiUrl + "/sync?excludeDomains=true");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var lease = AcquireClient(env);
        using var response = await lease.Client.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw await ErrorAsync(response, ct);
        }
        return await response.Content.ReadAsStringAsync(ct);
    }

    public Task CreateCipherAsync(ServerEnvironment env, string accessToken, JsonObject request, CancellationToken ct = default) =>
        SendAuthorizedAsync(env, HttpMethod.Post, "/ciphers", accessToken, request, ct);

    public Task UpdateCipherAsync(ServerEnvironment env, string accessToken, string id, JsonObject request, CancellationToken ct = default) =>
        SendAuthorizedAsync(env, HttpMethod.Put, "/ciphers/" + Uri.EscapeDataString(id), accessToken, request, ct);

    /// <summary>Moves the item to the trash (soft delete); it can be restored from the web vault.</summary>
    public Task SoftDeleteCipherAsync(ServerEnvironment env, string accessToken, string id, CancellationToken ct = default) =>
        SendAuthorizedAsync(env, HttpMethod.Put, "/ciphers/" + Uri.EscapeDataString(id) + "/delete", accessToken, null, ct);

    private async Task SendAuthorizedAsync(ServerEnvironment env, HttpMethod method, string path, string accessToken, JsonObject? body, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, env.ApiUrl + path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        if (body != null)
        {
            request.Content = JsonContent(body);
        }
        using var lease = AcquireClient(env);
        using var response = await lease.Client.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw await ErrorAsync(response, ct);
        }
    }

    private static Dictionary<string, string> BaseForm(string deviceId) => new()
    {
        ["deviceType"] = DeviceType,
        ["deviceIdentifier"] = deviceId,
        ["deviceName"] = "windows",
    };

    private static void AddTwoFactor(Dictionary<string, string> form, TwoFactorProvider? provider, string? token, bool remember)
    {
        if (provider != null && !string.IsNullOrEmpty(token))
        {
            form["twoFactorToken"] = token;
            form["twoFactorProvider"] = ((int)provider.Value).ToString();
            form["twoFactorRemember"] = remember ? "1" : "0";
        }
    }

    private async Task<TokenOutcome> TokenAsync(ServerEnvironment env, Dictionary<string, string> form, string? authEmail, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, env.IdentityUrl + "/connect/token")
        {
            Content = new FormUrlEncodedContent(form),
        };
        if (authEmail != null)
        {
            request.Headers.Add("Auth-Email", authEmail);
        }
        using var lease = AcquireClient(env);
        using var response = await lease.Client.SendAsync(request, ct);
        JsonNode? json = null;
        try
        {
            json = await ReadJsonAsync(response, ct);
        }
        catch (JsonException)
        {
        }

        if (response.IsSuccessStatusCode && json != null)
        {
            var access = J.Str(json, "access_token") ?? throw new BitwardenApiException(L.T("服务器未返回 access_token。", "The server did not return an access token."));
            var expiresIn = J.Int(json, "expires_in") ?? 3600;
            return new TokenOutcome.Success(new TokenResult(
                access,
                DateTimeOffset.UtcNow.AddSeconds(expiresIn),
                J.Str(json, "refresh_token"),
                J.Str(json, "TwoFactorToken"),
                J.Str(json, "Key")));
        }

        if (response.StatusCode == HttpStatusCode.BadRequest && json != null)
        {
            if (J.Get(json, "TwoFactorProviders2") is JsonObject providers && providers.Count > 0)
            {
                var list = new List<TwoFactorProvider>();
                string? emailHint = null;
                foreach (var kv in providers)
                {
                    if (int.TryParse(kv.Key, out var p))
                    {
                        list.Add((TwoFactorProvider)p);
                        if (p == (int)TwoFactorProvider.Email)
                        {
                            emailHint = J.Str(kv.Value, "Email");
                        }
                    }
                }
                return new TokenOutcome.TwoFactorRequired(list, emailHint, J.Str(json, "SsoEmail2faSessionToken"));
            }

            var message = J.Str(J.Get(json, "ErrorModel"), "Message");
            if (string.Equals(message, "new device verification required", StringComparison.OrdinalIgnoreCase))
            {
                return new TokenOutcome.NewDeviceVerificationRequired();
            }
        }

        return new TokenOutcome.Failed(ExtractError(json) ?? L.T($"登录失败 (HTTP {(int)response.StatusCode})。", $"Sign-in failed (HTTP {(int)response.StatusCode})."));
    }

    private static string? ExtractError(JsonNode? json)
    {
        if (json == null)
        {
            return null;
        }
        var model = J.Get(json, "ErrorModel");
        var message = J.Str(model, "Message") ?? J.Str(json, "message") ?? J.Str(json, "error_description") ?? J.Str(json, "error");
        if (message == "invalid_username_or_password")
        {
            return L.T("邮箱或主密码不正确。", "Incorrect email or master password.");
        }
        return message;
    }

    private static async Task<BitwardenApiException> ErrorAsync(HttpResponseMessage response, CancellationToken ct)
    {
        string? message = null;
        try
        {
            message = ExtractError(await ReadJsonAsync(response, ct));
        }
        catch (Exception)
        {
        }
        return new BitwardenApiException(message ?? L.T($"服务器返回错误 HTTP {(int)response.StatusCode}。", $"Server error HTTP {(int)response.StatusCode}."), response.StatusCode);
    }

    private static async Task<JsonNode?> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        var text = await response.Content.ReadAsStringAsync(ct);
        return string.IsNullOrWhiteSpace(text) ? null : JsonNode.Parse(text);
    }

    private static StringContent JsonContent(JsonNode node) =>
        new(node.ToJsonString(), Encoding.UTF8, "application/json");

    public void Dispose()
    {
        CertificateClientEntry? old;
        bool shouldDisposeDefault;
        lock (_clientGate)
        {
            shouldDisposeDefault = !_disposed;
            _disposed = true;
            _certificateEpoch++;
            old = _certificateClient;
            _certificateClient = null;
        }
        old?.Retire();
        if (shouldDisposeDefault)
        {
            _http.Dispose();
        }
    }
}
