using System.Net;
using System.Security.Cryptography;
using BwSshAgent.Core.Bitwarden;
using BwSshAgent.Core.Crypto;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Security;

public abstract record LoginStep
{
    public sealed record Done : LoginStep;
    public sealed record TwoFactor(IReadOnlyList<TwoFactorProvider> Providers, string? EmailHint) : LoginStep;
    public sealed record NewDeviceOtp : LoginStep;
    public sealed record Error(string Message) : LoginStep;
    public sealed record Cancelled : LoginStep;
}

/// <summary>Login (master password / API key, 2FA, new device verification), token refresh and sync.</summary>
public sealed class AccountManager : IDisposable
{
    private readonly BitwardenApi _api;
    private readonly VaultSession _session;
    private readonly SemaphoreSlim _syncGate = new(1, 1);
    private readonly Lock _stateGate = new();
    private PendingLogin? _pending;
    private CancellationTokenSource? _activeSyncCts;
    private CancellationTokenSource? _activeLoginCts;
    private CancellationTokenSource? _accountOpsCts = new();
    private bool _reloginSuspended;
    private int _activeLogins;
    private bool _syncing;
    private string? _lastSyncError;
    private bool _disposed;

    private sealed class PendingLogin : IDisposable
    {
        public required ServerEnvironment Env { get; init; }
        public required string Email { get; init; }
        public required byte[] MasterKey { get; init; }
        public required string PasswordHash { get; init; }
        public required KdfConfig Kdf { get; init; }
        public required string Salt { get; init; }
        public string? SsoEmailSessionToken { get; set; }
        public TwoFactorProvider? Provider { get; set; }
        public string? TwoFactorCode { get; set; }
        public bool Remember { get; set; }

        public void Dispose() => CryptographicOperations.ZeroMemory(MasterKey);
    }

    public AccountManager(VaultSession session, BitwardenApi? api = null)
    {
        _session = session;
        _api = api ?? new BitwardenApi();
        _session.LockedOrLoggedOut += OnSessionLockedOrLoggedOut;
    }

    public bool Syncing
    {
        get
        {
            lock (_stateGate)
            {
                return _syncing;
            }
        }
        private set
        {
            lock (_stateGate)
            {
                _syncing = value;
            }
        }
    }

    public bool IsSyncPaused
    {
        get
        {
            lock (_stateGate)
            {
                return _reloginSuspended || _activeLogins > 0 || _pending != null;
            }
        }
    }

    public DateTimeOffset? LastSync => _session.Snapshot?.SyncedAt;

    public string? LastSyncError
    {
        get
        {
            lock (_stateGate)
            {
                return _lastSyncError;
            }
        }
        private set
        {
            lock (_stateGate)
            {
                _lastSyncError = value;
            }
        }
    }

    public event Action? SyncStateChanged;

    /// <summary>
    /// Suspends background sync, cancels any in-flight sync, and drops cached mTLS clients
    /// so re-login reloads system certificates cleanly. Returns true if an in-flight sync was canceled.
    /// </summary>
    public bool BeginRelogin()
    {
        CancellationTokenSource? syncCts;
        CancellationTokenSource? loginCts;
        lock (_stateGate)
        {
            _reloginSuspended = true;
            syncCts = _activeSyncCts;
            loginCts = _activeLoginCts;
            ClearPendingLocked();
        }
        CancelQuietly(loginCts);
        CancelQuietly(syncCts);
        _api.ClearCertificateClients();
        return syncCts != null;
    }

    /// <summary>Resumes background sync after re-login finishes or is canceled.</summary>
    public void EndRelogin()
    {
        lock (_stateGate)
        {
            _reloginSuspended = false;
        }
    }

    /// <summary>Signs out, cancels in-flight sync/write/login operations, and clears cached mTLS clients.</summary>
    public void Logout()
    {
        CleanupForLogout();
        _session.Logout();
        _api.ClearCertificateClients();
    }

    public async Task<LoginStep> LoginWithPasswordAsync(ServerEnvironment env, string email, string password, CancellationToken ct = default)
    {
        var (loginCts, linkedCts) = BeginLoginAttempt(clearPending: true, resetCertificateClients: true, ct);
        if (loginCts == null || linkedCts == null)
        {
            return new LoginStep.Cancelled();
        }

        email = email.Trim();
        PendingLogin? pending = null;
        try
        {
            var loginToken = linkedCts.Token;
            var prelogin = await _api.PreloginAsync(env, email, loginToken);
            var masterKey = await Task.Run(() => KeyDerivation.DeriveMasterKey(password, prelogin.Salt, prelogin.Kdf), loginToken);
            pending = new PendingLogin
            {
                Env = env,
                Email = email,
                MasterKey = masterKey,
                PasswordHash = KeyDerivation.HashMasterPassword(masterKey, password),
                Kdf = prelogin.Kdf,
                Salt = prelogin.Salt,
            };

            if (!TryInstallPending(pending, loginCts))
            {
                pending.Dispose();
                pending = null;
                return new LoginStep.Cancelled();
            }

            var remembered = AccountStore.GetTwoFactorRemember(env, email);
            if (remembered != null)
            {
                var outcome = await _api.PasswordTokenAsync(env, email, pending.PasswordHash, AccountStore.DeviceId,
                    TwoFactorProvider.Remember, remembered, false, null, loginToken);
                if (outcome is TokenOutcome.TwoFactorRequired)
                {
                    AccountStore.SetTwoFactorRemember(env, email, null);
                }
                else
                {
                    return await HandleOutcomeAsync(pending, outcome, loginCts, loginToken);
                }
            }
            return await RequestTokenAsync(pending, null, loginCts, loginToken);
        }
        catch (OperationCanceledException) when (loginCts.IsCancellationRequested || ct.IsCancellationRequested)
        {
            ClearPendingIfSame(pending);
            return new LoginStep.Cancelled();
        }
        catch (Exception ex) when (ex is BitwardenApiException or HttpRequestException or TaskCanceledException or CryptographicException)
        {
            ClearPendingIfSame(pending);
            return new LoginStep.Error(FriendlyError(ex));
        }
        finally
        {
            EndLoginAttempt(loginCts, linkedCts);
        }
    }

    public async Task<LoginStep> SubmitTwoFactorAsync(TwoFactorProvider provider, string code, bool remember, CancellationToken ct = default)
    {
        PendingLogin? pending;
        lock (_stateGate)
        {
            pending = _pending;
        }
        if (pending == null)
        {
            return new LoginStep.Error(L.T("登录会话已失效，请重新登录。", "The sign-in session expired, please start again."));
        }

        var (loginCts, linkedCts) = BeginLoginAttempt(clearPending: false, resetCertificateClients: false, ct);
        if (loginCts == null || linkedCts == null)
        {
            return new LoginStep.Cancelled();
        }
        try
        {
            pending.Provider = provider;
            pending.TwoFactorCode = code.Trim().Replace(" ", "");
            pending.Remember = remember;
            return await RequestTokenAsync(pending, null, loginCts, linkedCts.Token);
        }
        finally
        {
            EndLoginAttempt(loginCts, linkedCts);
        }
    }

    public async Task<LoginStep> SubmitNewDeviceOtpAsync(string otp, CancellationToken ct = default)
    {
        PendingLogin? pending;
        lock (_stateGate)
        {
            pending = _pending;
        }
        if (pending == null)
        {
            return new LoginStep.Error(L.T("登录会话已失效，请重新登录。", "The sign-in session expired, please start again."));
        }

        var (loginCts, linkedCts) = BeginLoginAttempt(clearPending: false, resetCertificateClients: false, ct);
        if (loginCts == null || linkedCts == null)
        {
            return new LoginStep.Cancelled();
        }
        try
        {
            return await RequestTokenAsync(pending, otp.Trim(), loginCts, linkedCts.Token);
        }
        finally
        {
            EndLoginAttempt(loginCts, linkedCts);
        }
    }

    public async Task<string?> SendEmailCodeAsync(CancellationToken ct = default)
    {
        ServerEnvironment env;
        string email;
        string passwordHash;
        string? ssoToken;
        lock (_stateGate)
        {
            if (_pending == null)
            {
                return L.T("登录会话已失效，请重新登录。", "The sign-in session expired, please start again.");
            }
            env = _pending.Env;
            email = _pending.Email;
            passwordHash = _pending.PasswordHash;
            ssoToken = _pending.SsoEmailSessionToken;
        }
        try
        {
            await _api.SendEmailLoginCodeAsync(env, email, passwordHash, AccountStore.DeviceId, ssoToken, ct);
            return null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return null;
        }
        catch (Exception ex) when (ex is BitwardenApiException or HttpRequestException or TaskCanceledException)
        {
            return FriendlyError(ex);
        }
    }

    public async Task<LoginStep> LoginWithApiKeyAsync(ServerEnvironment env, string clientId, string clientSecret, string password, CancellationToken ct = default)
    {
        var (loginCts, linkedCts) = BeginLoginAttempt(clearPending: true, resetCertificateClients: true, ct);
        if (loginCts == null || linkedCts == null)
        {
            return new LoginStep.Cancelled();
        }

        clientId = clientId.Trim();
        clientSecret = clientSecret.Trim();
        try
        {
            var loginToken = linkedCts.Token;
            var outcome = await _api.ApiKeyTokenAsync(env, clientId, clientSecret, AccountStore.DeviceId, loginToken);
            if (outcome is not TokenOutcome.Success success)
            {
                return outcome is TokenOutcome.Failed f ? new LoginStep.Error(f.Message) : new LoginStep.Error(L.T("API Key 登录失败。", "API key sign-in failed."));
            }
            var syncJson = await _api.GetSyncJsonAsync(env, success.Token.AccessToken, loginToken);
            var snapshot = VaultSnapshot.FromSyncJson(syncJson);
            var prelogin = snapshot.Kdf != null && snapshot.Salt != null
                ? new PreloginResult(snapshot.Kdf, snapshot.Salt)
                : await _api.PreloginAsync(env, snapshot.Email, loginToken);
            var masterKey = await Task.Run(() => KeyDerivation.DeriveMasterKey(password, prelogin.Salt, prelogin.Kdf), loginToken);
            SymmetricKey userKey;
            try
            {
                userKey = KeyDerivation.DecryptUserKey(masterKey, snapshot.EncUserKey ?? throw new BitwardenApiException(L.T("同步数据中缺少用户密钥。", "The sync response has no user key.")));
            }
            catch (CryptographicException)
            {
                return new LoginStep.Error(L.T("主密码不正确。", "Incorrect master password."));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
            }

            if (loginToken.IsCancellationRequested)
            {
                userKey.Dispose();
                return new LoginStep.Cancelled();
            }

            var account = new AccountState
            {
                Environment = env,
                Email = snapshot.Email,
                UserId = snapshot.UserId,
                Kdf = prelogin.Kdf,
                Salt = prelogin.Salt,
                AccessToken = success.Token.AccessToken,
                AccessTokenExpiry = success.Token.ExpiresAt,
                ApiClientId = clientId,
                ApiClientSecret = clientSecret,
            };
            await _session.SetLoggedInAsync(account, snapshot, userKey);
            OnLoginCompleted();
            return new LoginStep.Done();
        }
        catch (OperationCanceledException) when (loginCts.IsCancellationRequested || ct.IsCancellationRequested)
        {
            return new LoginStep.Cancelled();
        }
        catch (Exception ex) when (ex is BitwardenApiException or HttpRequestException or TaskCanceledException or UnsupportedEncryptionException or UnlockException)
        {
            return new LoginStep.Error(FriendlyError(ex));
        }
        finally
        {
            EndLoginAttempt(loginCts, linkedCts);
        }
    }

    private async Task<LoginStep> RequestTokenAsync(PendingLogin p, string? newDeviceOtp, CancellationTokenSource loginCts, CancellationToken ct)
    {
        try
        {
            var outcome = await _api.PasswordTokenAsync(p.Env, p.Email, p.PasswordHash, AccountStore.DeviceId,
                p.Provider, p.TwoFactorCode, p.Remember, newDeviceOtp, ct);
            return await HandleOutcomeAsync(p, outcome, loginCts, ct);
        }
        catch (OperationCanceledException) when (loginCts.IsCancellationRequested || ct.IsCancellationRequested)
        {
            return new LoginStep.Cancelled();
        }
        catch (Exception ex) when (ex is BitwardenApiException or HttpRequestException or TaskCanceledException)
        {
            return new LoginStep.Error(FriendlyError(ex));
        }
    }

    private async Task<LoginStep> HandleOutcomeAsync(PendingLogin p, TokenOutcome outcome, CancellationTokenSource loginCts, CancellationToken ct)
    {
        switch (outcome)
        {
            case TokenOutcome.TwoFactorRequired tf:
                p.SsoEmailSessionToken = tf.SsoEmail2FaSessionToken;
                var usable = tf.Providers.Where(x => x is TwoFactorProvider.Authenticator or TwoFactorProvider.Email or TwoFactorProvider.YubiKey).ToList();
                if (usable.Count == 0)
                {
                    return new LoginStep.Error(L.T("此账户只启用了本客户端不支持的两步验证方式（Duo / WebAuthn 等）。请在账户中额外启用验证器 App 或邮件验证。", "This account only has two-step methods this app does not support (Duo, WebAuthn...). Enable an authenticator app or email as well."));
                }
                if (p.Provider != null && p.TwoFactorCode != null)
                {
                    p.TwoFactorCode = null;
                    return new LoginStep.Error(L.T("验证码不正确，请重试。", "Incorrect code, please try again."));
                }
                return new LoginStep.TwoFactor(usable, tf.EmailHint);

            case TokenOutcome.NewDeviceVerificationRequired:
                return new LoginStep.NewDeviceOtp();

            case TokenOutcome.Failed f:
                return new LoginStep.Error(f.Message);

            case TokenOutcome.Success s:
                return await CompleteLoginAsync(p, s.Token, loginCts, ct);
        }
        return new LoginStep.Error(L.T("未知的登录响应。", "Unexpected sign-in response."));
    }

    private async Task<LoginStep> CompleteLoginAsync(PendingLogin p, TokenResult token, CancellationTokenSource loginCts, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            return new LoginStep.Cancelled();
        }
        if (p.Remember && token.TwoFactorRememberToken != null)
        {
            AccountStore.SetTwoFactorRemember(p.Env, p.Email, token.TwoFactorRememberToken);
        }

        var syncJson = await _api.GetSyncJsonAsync(p.Env, token.AccessToken, ct);
        var snapshot = VaultSnapshot.FromSyncJson(syncJson);

        var masterKey = CopyPendingMasterKey(p, loginCts, ct);
        if (masterKey == null)
        {
            return new LoginStep.Cancelled();
        }
        SymmetricKey userKey;
        try
        {
            userKey = KeyDerivation.DecryptUserKey(masterKey, snapshot.EncUserKey ?? token.EncUserKey
                ?? throw new BitwardenApiException(L.T("服务器未返回用户密钥。", "The server did not return a user key.")));
        }
        catch (UnsupportedEncryptionException ex)
        {
            return new LoginStep.Error(ex.Message);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }

        if (!TryConsumePending(p, loginCts, ct))
        {
            userKey.Dispose();
            return new LoginStep.Cancelled();
        }

        var account = new AccountState
        {
            Environment = p.Env,
            Email = string.IsNullOrEmpty(snapshot.Email) ? p.Email : snapshot.Email,
            UserId = snapshot.UserId,
            Kdf = p.Kdf,
            Salt = p.Salt,
            AccessToken = token.AccessToken,
            AccessTokenExpiry = token.ExpiresAt,
            RefreshToken = token.RefreshToken,
        };
        await _session.SetLoggedInAsync(account, snapshot, userKey);
        OnLoginCompleted();
        return new LoginStep.Done();
    }

    public void CancelLogin()
    {
        CancellationTokenSource? loginCts;
        lock (_stateGate)
        {
            loginCts = _activeLoginCts;
            ClearPendingLocked();
        }
        CancelQuietly(loginCts);
    }

    private (CancellationTokenSource? LoginCts, CancellationTokenSource? LinkedCts) BeginLoginAttempt(
        bool clearPending, bool resetCertificateClients, CancellationToken ct)
    {
        CancellationTokenSource? prevLoginCts;
        CancellationTokenSource? syncCts;
        CancellationTokenSource loginCts;
        CancellationTokenSource linkedCts;
        lock (_stateGate)
        {
            if (_disposed)
            {
                return (null, null);
            }
            prevLoginCts = _activeLoginCts;
            loginCts = new CancellationTokenSource();
            _activeLoginCts = loginCts;
            linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, loginCts.Token);
            if (clearPending)
            {
                ClearPendingLocked();
            }
            _activeLogins++;
            syncCts = _activeSyncCts;
        }
        CancelQuietly(prevLoginCts);
        CancelQuietly(syncCts);
        if (resetCertificateClients)
        {
            _api.ClearCertificateClients();
        }
        return (loginCts, linkedCts);
    }

    private void EndLoginAttempt(CancellationTokenSource loginCts, CancellationTokenSource linkedCts)
    {
        lock (_stateGate)
        {
            if (ReferenceEquals(_activeLoginCts, loginCts))
            {
                _activeLoginCts = null;
            }
            if (_activeLogins > 0)
            {
                _activeLogins--;
            }
        }
        linkedCts.Dispose();
        loginCts.Dispose();
    }

    private bool TryInstallPending(PendingLogin pending, CancellationTokenSource loginCts)
    {
        lock (_stateGate)
        {
            if (_disposed || loginCts.IsCancellationRequested || !ReferenceEquals(_activeLoginCts, loginCts))
            {
                return false;
            }
            ClearPendingLocked();
            _pending = pending;
            return true;
        }
    }

    private byte[]? CopyPendingMasterKey(PendingLogin pending, CancellationTokenSource loginCts, CancellationToken ct)
    {
        lock (_stateGate)
        {
            if (_disposed || ct.IsCancellationRequested || loginCts.IsCancellationRequested || !ReferenceEquals(_pending, pending))
            {
                return null;
            }
            return (byte[])pending.MasterKey.Clone();
        }
    }

    private bool TryConsumePending(PendingLogin pending, CancellationTokenSource loginCts, CancellationToken ct)
    {
        lock (_stateGate)
        {
            if (_disposed || ct.IsCancellationRequested || loginCts.IsCancellationRequested || !ReferenceEquals(_pending, pending))
            {
                return false;
            }
            ClearPendingLocked();
            return true;
        }
    }

    private void ClearPendingIfSame(PendingLogin? pending)
    {
        if (pending == null)
        {
            return;
        }
        lock (_stateGate)
        {
            if (ReferenceEquals(_pending, pending))
            {
                ClearPendingLocked();
            }
        }
    }

    private void ClearPendingLocked()
    {
        _pending?.Dispose();
        _pending = null;
    }

    private void OnLoginCompleted()
    {
        lock (_stateGate)
        {
            _reloginSuspended = false;
            _lastSyncError = null;
        }
        SyncStateChanged?.Invoke();
    }

    private void OnSessionLockedOrLoggedOut()
    {
        if (_session.State == VaultState.LoggedOut)
        {
            CleanupForLogout();
            _api.ClearCertificateClients();
        }
    }

    private void CleanupForLogout()
    {
        CancellationTokenSource? syncCts;
        CancellationTokenSource? loginCts;
        CancellationTokenSource? opsCts;
        bool hadError;
        lock (_stateGate)
        {
            _reloginSuspended = false;
            syncCts = _activeSyncCts;
            loginCts = _activeLoginCts;
            opsCts = _accountOpsCts;
            _accountOpsCts = _disposed ? null : new CancellationTokenSource();
            ClearPendingLocked();
            hadError = _lastSyncError != null;
            _lastSyncError = null;
        }
        CancelQuietly(loginCts);
        CancelQuietly(syncCts);
        if (opsCts != null)
        {
            CancelQuietly(opsCts);
            opsCts.Dispose();
        }
        if (hadError)
        {
            SyncStateChanged?.Invoke();
        }
    }

    private static void CancelQuietly(CancellationTokenSource? cts)
    {
        if (cts == null)
        {
            return;
        }
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>Downloads /sync. Works while locked: data stays encrypted until the next unlock.</summary>
    public async Task<bool> SyncAsync(CancellationToken ct = default)
    {
        if (IsSyncPaused)
        {
            return false;
        }
        if (!_session.TryCaptureAccount(out var account, out var generation) || account.NeedsReauth)
        {
            return false;
        }
        if (!await _syncGate.WaitAsync(0, ct))
        {
            return false;
        }

        CancellationTokenSource? syncCts = null;
        CancellationTokenSource? linkedCts = null;
        var notifiedSyncing = false;
        try
        {
            lock (_stateGate)
            {
                if (_disposed || _reloginSuspended || _activeLogins > 0 || _pending != null || _accountOpsCts == null)
                {
                    return false;
                }
                syncCts = new CancellationTokenSource();
                _activeSyncCts = syncCts;
                linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, syncCts.Token, _accountOpsCts.Token);
            }

            if (!_session.TryCaptureAccount(out account, out generation) || account.NeedsReauth)
            {
                return false;
            }

            Syncing = true;
            notifiedSyncing = true;
            SyncStateChanged?.Invoke();

            var syncToken = linkedCts.Token;
            var token = await EnsureAccessTokenAsync(account, generation, forceRefresh: false, syncToken);
            string json;
            try
            {
                json = await _api.GetSyncJsonAsync(account.Environment, token, syncToken);
            }
            catch (BitwardenApiException ex) when (ex.Status == HttpStatusCode.Unauthorized)
            {
                token = await EnsureAccessTokenAsync(account, generation, forceRefresh: true, syncToken);
                json = await _api.GetSyncJsonAsync(account.Environment, token, syncToken);
            }

            syncToken.ThrowIfCancellationRequested();
            var snapshot = VaultSnapshot.FromSyncJson(json);
            if (!string.Equals(snapshot.UserId, account.UserId, StringComparison.OrdinalIgnoreCase))
            {
                throw new BitwardenApiException(L.T("同步返回了不同的用户。", "Sync returned a different user."));
            }

            if (IsSyncPaused || !_session.ApplySnapshot(snapshot, generation))
            {
                return false;
            }

            lock (_stateGate)
            {
                if (_session.AccountGeneration == generation)
                {
                    _lastSyncError = null;
                }
            }
            Log.Info($"Sync complete: {snapshot.SshCiphers.Count} SSH item(s)");
            return true;
        }
        catch (OperationCanceledException) when (syncCts?.IsCancellationRequested == true ||
                                                 linkedCts?.IsCancellationRequested == true ||
                                                 _session.AccountGeneration != generation)
        {
            return false;
        }
        catch (Exception ex) when (ex is BitwardenApiException or HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            if (!IsSyncPaused && _session.AccountGeneration == generation &&
                syncCts?.IsCancellationRequested != true && linkedCts?.IsCancellationRequested != true)
            {
                LastSyncError = FriendlyError(ex);
                Log.Warn("Sync failed: " + LastSyncError);
            }
            return false;
        }
        finally
        {
            lock (_stateGate)
            {
                if (ReferenceEquals(_activeSyncCts, syncCts))
                {
                    _activeSyncCts = null;
                }
                _syncing = false;
            }
            linkedCts?.Dispose();
            syncCts?.Dispose();
            _syncGate.Release();
            if (notifiedSyncing)
            {
                SyncStateChanged?.Invoke();
            }
        }
    }

    /// <summary>Saves a new SSH key to the personal vault. Returns an error message, or null on success.</summary>
    public Task<string?> AddSshKeyAsync(string name, SshPrivateKey key, CancellationToken ct = default) =>
        WriteAsync(async (account, token, userKey, opCt) =>
        {
            var pem = SshKeyFactory.ToOpenSshPem(key);
            var request = CipherRequests.NewSshKey(account.UserId, userKey, name.Trim(), pem, key.PublicKeyLine(""), key.Fingerprint);
            await _api.CreateCipherAsync(account.Environment, token, request, opCt);
            Log.Info("SSH key item created");
        }, ct);

    public Task<string?> RenameSshKeyAsync(string cipherId, string newName, CancellationToken ct = default) =>
        WriteAsync(async (account, token, userKey, opCt) =>
        {
            var snapshot = _session.Snapshot ?? throw new BitwardenApiException(L.T("本地没有密码库数据。", "No local vault data."));
            var cipher = snapshot.SshCiphers.FirstOrDefault(c => c.Id == cipherId) ?? throw new BitwardenApiException(L.T("找不到该条目，请先同步。", "Item not found, please sync first."));
            using var cipherKey = VaultDecryptor.ResolveCipherKey(snapshot, cipher, userKey);
            var request = CipherRequests.Rename(cipher, account.UserId, cipherKey, newName.Trim());
            await _api.UpdateCipherAsync(account.Environment, token, cipherId, request, opCt);
            Log.Info("SSH key item renamed");
        }, ct);

    public Task<string?> DeleteSshKeyAsync(string cipherId, CancellationToken ct = default) =>
        WriteAsync(async (account, token, _, opCt) =>
        {
            await _api.SoftDeleteCipherAsync(account.Environment, token, cipherId, opCt);
            Log.Info("SSH key item moved to trash");
        }, ct);

    private async Task<string?> WriteAsync(Func<AccountState, string, SymmetricKey, CancellationToken, Task> action, CancellationToken ct)
    {
        CancellationTokenSource? linkedCts;
        lock (_stateGate)
        {
            if (_disposed || _accountOpsCts == null)
            {
                return L.T("未登录。", "Not signed in.");
            }
            linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, _accountOpsCts.Token);
        }

        using (linkedCts)
        {
            if (!_session.TryCaptureAccount(out var account, out var generation))
            {
                return L.T("未登录。", "Not signed in.");
            }
            if (account.NeedsReauth)
            {
                return L.T("登录已过期，请先重新登录。", "Session expired, please sign in again.");
            }
            using var userKey = _session.CopyUserKey();
            if (userKey == null)
            {
                return L.T("请先解锁密码库。", "Unlock the vault first.");
            }
            var opToken = linkedCts.Token;
            try
            {
                var token = await EnsureAccessTokenAsync(account, generation, forceRefresh: false, opToken);
                try
                {
                    await action(account, token, userKey, opToken);
                }
                catch (BitwardenApiException ex) when (ex.Status == HttpStatusCode.Unauthorized)
                {
                    token = await EnsureAccessTokenAsync(account, generation, forceRefresh: true, opToken);
                    await action(account, token, userKey, opToken);
                }
            }
            catch (OperationCanceledException) when (opToken.IsCancellationRequested || _session.AccountGeneration != generation)
            {
                return L.T("账户状态已变化，操作已取消。", "Account state changed, operation cancelled.");
            }
            catch (Exception ex) when (ex is BitwardenApiException or HttpRequestException or TaskCanceledException or CryptographicException or InvalidOperationException)
            {
                return FriendlyError(ex);
            }
            if (!IsSyncPaused && _session.AccountGeneration == generation)
            {
                await SyncAsync(ct);
            }
            return null;
        }
    }

    private async Task<string> EnsureAccessTokenAsync(AccountState account, long generation, bool forceRefresh, CancellationToken ct)
    {
        if (!forceRefresh && account.AccessToken != null && account.AccessTokenExpiry > DateTimeOffset.UtcNow.AddMinutes(2))
        {
            return account.AccessToken;
        }
        try
        {
            TokenResult token;
            if (account.ApiClientId != null && account.ApiClientSecret != null)
            {
                var outcome = await _api.ApiKeyTokenAsync(account.Environment, account.ApiClientId, account.ApiClientSecret, AccountStore.DeviceId, ct);
                token = outcome is TokenOutcome.Success s
                    ? s.Token
                    : throw new BitwardenApiException(outcome is TokenOutcome.Failed f ? f.Message : L.T("API Key 已失效。", "The API key is no longer valid."), HttpStatusCode.Unauthorized);
            }
            else if (account.RefreshToken != null)
            {
                token = await _api.RefreshAsync(account.Environment, account.RefreshToken, ct);
            }
            else
            {
                throw new BitwardenApiException(L.T("没有可用的刷新令牌。", "No refresh token available."), HttpStatusCode.Unauthorized);
            }
            ct.ThrowIfCancellationRequested();
            account.AccessToken = token.AccessToken;
            account.AccessTokenExpiry = token.ExpiresAt;
            account.RefreshToken = token.RefreshToken ?? account.RefreshToken;
            if (!_session.UpdateAccount(account, generation))
            {
                throw new OperationCanceledException(ct);
            }
            return token.AccessToken;
        }
        catch (BitwardenApiException ex) when (ex.Status is HttpStatusCode.Unauthorized or HttpStatusCode.BadRequest)
        {
            if (!ct.IsCancellationRequested)
            {
                account.NeedsReauth = true;
                account.AccessToken = null;
                _session.UpdateAccount(account, generation);
            }
            throw new BitwardenApiException(L.T("登录已过期，需要重新登录才能同步（已缓存的密钥仍可使用）。", "Session expired. Sign in again to sync (cached keys still work)."));
        }
    }

    private static string FriendlyError(Exception ex) => ex switch
    {
        TaskCanceledException => L.T("连接服务器超时。", "Connection to the server timed out."),
        HttpRequestException h => L.T("无法连接服务器：", "Cannot reach the server: ") + h.Message,
        _ => ex.Message,
    };

    public void Dispose()
    {
        _session.LockedOrLoggedOut -= OnSessionLockedOrLoggedOut;
        CancellationTokenSource? syncCts;
        CancellationTokenSource? loginCts;
        CancellationTokenSource? opsCts;
        lock (_stateGate)
        {
            _disposed = true;
            syncCts = _activeSyncCts;
            loginCts = _activeLoginCts;
            opsCts = _accountOpsCts;
            _accountOpsCts = null;
            ClearPendingLocked();
        }
        CancelQuietly(loginCts);
        CancelQuietly(syncCts);
        if (opsCts != null)
        {
            CancelQuietly(opsCts);
            opsCts.Dispose();
        }
        _api.Dispose();
    }
}
