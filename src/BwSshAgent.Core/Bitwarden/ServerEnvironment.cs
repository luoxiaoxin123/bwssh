namespace BwSshAgent.Core.Bitwarden;

public enum ServerKind
{
    BitwardenUs,
    BitwardenEu,
    SelfHosted,
}

public sealed record ServerEnvironment(ServerKind Kind, string? BaseUrl = null, string? CustomIdentityUrl = null, string? CustomApiUrl = null)
{
    public string? ClientCertificateThumbprint { get; init; }
    public bool UseAutomaticClientCertificate { get; init; }
    internal bool UsesClientCertificate => UseAutomaticClientCertificate || ClientCertificateThumbprint is { Length: > 0 };

    public static ServerEnvironment Us { get; } = new(ServerKind.BitwardenUs);
    public static ServerEnvironment Eu { get; } = new(ServerKind.BitwardenEu);

    public static ServerEnvironment SelfHosted(string baseUrl, string? identityUrl = null, string? apiUrl = null,
        string? clientCertificateThumbprint = null, bool useAutomaticClientCertificate = false)
    {
        var normalized = Normalize(baseUrl) ?? throw new ArgumentException(L.T("服务器地址无效。", "Invalid server URL."));
        var env = new ServerEnvironment(ServerKind.SelfHosted, normalized, Normalize(identityUrl), Normalize(apiUrl));
        var thumbprint = string.IsNullOrWhiteSpace(clientCertificateThumbprint) ? null :
            string.Concat(clientCertificateThumbprint.Where(c => !char.IsWhiteSpace(c) && c != '\u200e')).ToUpperInvariant();
        if (thumbprint != null && (thumbprint.Length != 40 || !thumbprint.All(Uri.IsHexDigit)))
        {
            throw new ArgumentException(L.T("请输入 Windows 客户端证书的 40 位十六进制指纹。", "Enter the 40-digit hexadecimal Windows client certificate thumbprint."));
        }
        env = env with
        {
            ClientCertificateThumbprint = thumbprint,
            UseAutomaticClientCertificate = useAutomaticClientCertificate && thumbprint == null,
        };
        if (env.UsesClientCertificate && (!env.UsesHttpsForBitwarden ||
            (!string.IsNullOrWhiteSpace(identityUrl) && env.CustomIdentityUrl == null) ||
            (!string.IsNullOrWhiteSpace(apiUrl) && env.CustomApiUrl == null)))
        {
            throw new ArgumentException(L.T("使用客户端证书时，Identity 和 API 地址都必须使用 HTTPS。", "Identity and API must both use HTTPS when using a client certificate."));
        }
        return env;
    }

    internal bool UsesHttpsForBitwarden => IsHttps(IdentityUrl) && IsHttps(ApiUrl);

    private static bool IsHttps(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;

    public string IdentityUrl => Kind switch
    {
        ServerKind.BitwardenUs => "https://identity.bitwarden.com",
        ServerKind.BitwardenEu => "https://identity.bitwarden.eu",
        _ => CustomIdentityUrl ?? BaseUrl + "/identity",
    };

    public string ApiUrl => Kind switch
    {
        ServerKind.BitwardenUs => "https://api.bitwarden.com",
        ServerKind.BitwardenEu => "https://api.bitwarden.eu",
        _ => CustomApiUrl ?? BaseUrl + "/api",
    };

    public string DisplayName => Kind switch
    {
        ServerKind.BitwardenUs => "bitwarden.com",
        ServerKind.BitwardenEu => "bitwarden.eu",
        _ => BaseUrl ?? CustomApiUrl ?? L.T("自托管", "Self-hosted"),
    };

    private static string? Normalize(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }
        url = url.Trim().TrimEnd('/');
        if (!url.Contains("://", StringComparison.Ordinal))
        {
            url = "https://" + url;
        }
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            return null;
        }
        return url;
    }
}
