using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using BwSshAgent.Core.Bitwarden;
using BwSshAgent.Core.Crypto;
using BwSshAgent.Core.Ssh;

namespace BwSshAgent.Core.Security;

public enum VaultState
{
    LoggedOut,
    Locked,
    Unlocked,
}

public sealed class UnlockException(string message) : Exception(message);

/// <summary>
/// Holds lock state, the user key and decrypted SSH keys while unlocked. Locking zeroes and disposes all of it.
/// </summary>
public sealed class VaultSession
{
    // Lock ordering: always acquire _storageGate before _gate, never the reverse.
    // Never invoke events or await while holding either lock.
    private readonly Lock _gate = new();
    private readonly Lock _storageGate = new();
    private readonly Dictionary<string, SshPrivateKey> _privateKeys = new(StringComparer.OrdinalIgnoreCase);
    private SymmetricKey? _userKey;
    private List<PublicKeyEntry> _publicKeys = [];
    private VaultState _state = VaultState.LoggedOut;
    private AccountState? _account;
    private VaultSnapshot? _snapshot;
    private IReadOnlyList<string> _decryptErrors = [];
    private bool _hasEverUnlocked;
    private long _accountGeneration;

    private sealed class PreparedKeys(
        Dictionary<string, SshPrivateKey> privateKeys,
        List<PublicKeyEntry> publicKeys,
        List<string> errors) : IDisposable
    {
        public Dictionary<string, SshPrivateKey> PrivateKeys { get; } = privateKeys;
        public List<PublicKeyEntry> PublicKeys { get; } = publicKeys;
        public List<string> Errors { get; } = errors;

        public void Dispose()
        {
            foreach (var key in PrivateKeys.Values)
            {
                key.Dispose();
            }
            PrivateKeys.Clear();
        }
    }

    public VaultSession()
    {
        Pin = new PinProtector();
        Hello = new HelloProtector();
    }

    public PinProtector Pin { get; }
    public HelloProtector Hello { get; }

    public VaultState State
    {
        get
        {
            lock (_gate)
            {
                return _state;
            }
        }
    }

    public AccountState? Account
    {
        get
        {
            lock (_gate)
            {
                return _account;
            }
        }
    }

    public VaultSnapshot? Snapshot
    {
        get
        {
            lock (_gate)
            {
                return _snapshot;
            }
        }
    }

    public IReadOnlyList<string> DecryptErrors
    {
        get
        {
            lock (_gate)
            {
                return _decryptErrors;
            }
        }
    }

    public bool HasEverUnlocked
    {
        get
        {
            lock (_gate)
            {
                return _hasEverUnlocked;
            }
        }
    }

    /// <summary>Monotonically incremented whenever the active account is initialized, replaced by login, or logged out.</summary>
    public long AccountGeneration
    {
        get
        {
            lock (_gate)
            {
                return _accountGeneration;
            }
        }
    }

    public IReadOnlyList<PublicKeyEntry> PublicKeys
    {
        get
        {
            lock (_gate)
            {
                return _publicKeys.ToList();
            }
        }
    }

    /// <summary>Raised after any state change (login, unlock, lock, logout, key refresh).</summary>
    public event Action? Changed;

    /// <summary>Raised when the vault transitions to unlocked.</summary>
    public event Action? Unlocked;

    /// <summary>Raised when the vault is locked or logged out.</summary>
    public event Action? LockedOrLoggedOut;

    public bool TryCaptureAccount([NotNullWhen(true)] out AccountState? account, out long generation)
    {
        lock (_gate)
        {
            generation = _accountGeneration;
            if (_state == VaultState.LoggedOut || _account == null)
            {
                account = null;
                return false;
            }
            account = _account.Clone();
            return true;
        }
    }

    public void Initialize()
    {
        lock (_storageGate)
        {
            var account = AccountStore.LoadAccount();
            var snapshot = AccountStore.LoadSnapshot();
            var publicKeys = account == null ? [] : AccountStore.LoadPublicKeys();
            lock (_gate)
            {
                ClearSecrets();
                _accountGeneration++;
                _account = account;
                _snapshot = snapshot;
                _publicKeys = publicKeys;
                _decryptErrors = [];
                _state = account == null ? VaultState.LoggedOut : VaultState.Locked;
            }
        }
    }

    public void UpdateAccount(AccountState account) => UpdateAccountCore(account, expectedGeneration: null);

    public bool UpdateAccount(AccountState account, long expectedGeneration) => UpdateAccountCore(account, expectedGeneration);

    private bool UpdateAccountCore(AccountState account, long? expectedGeneration)
    {
        lock (_storageGate)
        {
            AccountState saved;
            lock (_gate)
            {
                if (_state == VaultState.LoggedOut || _account == null)
                {
                    return false;
                }
                if (expectedGeneration is { } gen && _accountGeneration != gen)
                {
                    return false;
                }
                saved = account.Clone();
                _account = saved;
            }
            AccountStore.SaveAccount(saved);
        }
        Changed?.Invoke();
        return true;
    }

    public async Task UnlockWithMasterPasswordAsync(string password)
    {
        AccountState account;
        VaultSnapshot snapshot;
        long generation;
        lock (_gate)
        {
            if (_state == VaultState.LoggedOut || _account == null)
            {
                throw new UnlockException(L.T("未登录。", "Not signed in."));
            }
            account = _account.Clone();
            snapshot = _snapshot ?? throw new UnlockException(L.T("本地没有密码库数据，请先联网同步。", "No local vault data, please sync while online."));
            generation = _accountGeneration;
        }

        var encUserKey = snapshot.EncUserKey ?? throw new UnlockException(L.T("同步数据中缺少用户密钥。", "The sync data has no user key."));
        var kdf = snapshot.Kdf ?? account.Kdf ?? throw new UnlockException(L.T("缺少 KDF 参数，请重新登录。", "KDF parameters are missing, please sign in again."));
        var salt = snapshot.Salt ?? account.Salt ?? KeyDerivation.NormalizeEmailSalt(account.Email);

        SymmetricKey userKey;
        try
        {
            userKey = await Task.Run(() =>
            {
                var masterKey = KeyDerivation.DeriveMasterKey(password, salt, kdf);
                try
                {
                    return KeyDerivation.DecryptUserKey(masterKey, encUserKey);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(masterKey);
                }
            });
        }
        catch (UnsupportedEncryptionException ex)
        {
            throw new UnlockException(ex.Message);
        }
        catch (CryptographicException)
        {
            throw new UnlockException(L.T("主密码不正确。", "Incorrect master password."));
        }
        await UnlockWithUserKeyCoreAsync(userKey, restorePin: true, expectedGeneration: generation);
    }

    public async Task UnlockWithPinAsync(string pin)
    {
        var generation = RequireUnlockableGeneration();
        SymmetricKey userKey;
        try
        {
            userKey = await Pin.UnlockAsync(pin);
        }
        catch (PinException ex)
        {
            throw new UnlockException(ex.Message);
        }
        await UnlockWithUserKeyCoreAsync(userKey, restorePin: false, expectedGeneration: generation);
    }

    public async Task UnlockWithHelloAsync()
    {
        var generation = RequireUnlockableGeneration();
        SymmetricKey userKey;
        try
        {
            userKey = await Hello.UnlockAsync();
        }
        catch (HelloException ex)
        {
            throw new UnlockException(ex.Message);
        }
        await UnlockWithUserKeyCoreAsync(userKey, restorePin: true, expectedGeneration: generation);
    }

    /// <summary>Takes ownership of <paramref name="userKey"/>.</summary>
    public Task UnlockWithUserKeyAsync(SymmetricKey userKey, bool restorePin) =>
        UnlockWithUserKeyCoreAsync(userKey, restorePin, expectedGeneration: null);

    private long RequireUnlockableGeneration()
    {
        lock (_gate)
        {
            if (_state == VaultState.LoggedOut || _account == null)
            {
                throw new UnlockException(L.T("未登录。", "Not signed in."));
            }
            if (_snapshot == null)
            {
                throw new UnlockException(L.T("本地没有密码库数据。", "No local vault data."));
            }
            return _accountGeneration;
        }
    }

    private async Task UnlockWithUserKeyCoreAsync(SymmetricKey userKey, bool restorePin, long? expectedGeneration)
    {
        PreparedKeys? prepared = null;
        var userKeyOwned = true;
        try
        {
            while (true)
            {
                VaultSnapshot snapshot;
                lock (_gate)
                {
                    if (_state == VaultState.LoggedOut || _account == null || (expectedGeneration is { } gen && _accountGeneration != gen))
                    {
                        throw new UnlockException(L.T("未登录。", "Not signed in."));
                    }
                    snapshot = _snapshot ?? throw new UnlockException(L.T("本地没有密码库数据。", "No local vault data."));
                }

                prepared?.Dispose();
                prepared = PrepareKeys(snapshot, userKey);

                var snapshotChanged = false;
                int loadedCount = 0;
                IReadOnlyList<string>? errorsToLog = null;

                lock (_storageGate)
                {
                    List<PublicKeyEntry>? publicKeysToSave = null;
                    lock (_gate)
                    {
                        if (_state == VaultState.LoggedOut || _account == null || (expectedGeneration is { } gen && _accountGeneration != gen))
                        {
                            throw new UnlockException(L.T("未登录。", "Not signed in."));
                        }
                        if (!ReferenceEquals(_snapshot, snapshot))
                        {
                            snapshotChanged = true;
                        }
                        else
                        {
                            InstallPreparedKeysLocked(prepared);
                            loadedCount = _privateKeys.Count;
                            publicKeysToSave = prepared.PublicKeys;
                            errorsToLog = prepared.Errors;
                            prepared = null;
                            _userKey?.Dispose();
                            _userKey = userKey;
                            userKeyOwned = false;
                            _state = VaultState.Unlocked;
                            _hasEverUnlocked = true;
                        }
                    }

                    if (!snapshotChanged && publicKeysToSave != null)
                    {
                        AccountStore.SavePublicKeys(publicKeysToSave);
                    }
                }

                if (snapshotChanged)
                {
                    continue;
                }

                if (errorsToLog != null)
                {
                    foreach (var e in errorsToLog)
                    {
                        Log.Warn("Key load: " + e);
                    }
                }
                Log.Info($"Vault unlocked, {loadedCount} SSH key(s) loaded");
                Changed?.Invoke();
                Unlocked?.Invoke();

                if (restorePin)
                {
                    using var copy = CopyUserKey();
                    if (copy != null)
                    {
                        await Pin.RestoreAfterUnlockAsync(copy);
                    }
                }
                return;
            }
        }
        finally
        {
            prepared?.Dispose();
            if (userKeyOwned)
            {
                userKey.Dispose();
            }
        }
    }

    public async Task SetLoggedInAsync(AccountState account, VaultSnapshot snapshot, SymmetricKey userKey)
    {
        PreparedKeys? prepared = null;
        var userKeyOwned = true;
        try
        {
            prepared = PrepareKeys(snapshot, userKey);

            string? previousUser;
            lock (_gate)
            {
                previousUser = _account?.UserId;
            }
            if (previousUser != null && !string.Equals(previousUser, account.UserId, StringComparison.OrdinalIgnoreCase))
            {
                Pin.Disable();
                await Hello.DisableAsync();
            }

            int loadedCount;
            IReadOnlyList<string> errorsToLog;
            lock (_storageGate)
            {
                AccountState saved;
                List<PublicKeyEntry> publicKeysToSave;
                lock (_gate)
                {
                    _accountGeneration++;
                    saved = account.Clone();
                    _account = saved;
                    _snapshot = snapshot;
                    InstallPreparedKeysLocked(prepared);
                    loadedCount = _privateKeys.Count;
                    publicKeysToSave = prepared.PublicKeys;
                    errorsToLog = prepared.Errors;
                    prepared = null;
                    _userKey?.Dispose();
                    _userKey = userKey;
                    userKeyOwned = false;
                    _state = VaultState.Unlocked;
                    _hasEverUnlocked = true;
                }
                AccountStore.SaveAccount(saved);
                AccountStore.SaveSnapshot(snapshot);
                AccountStore.SavePublicKeys(publicKeysToSave);
            }

            foreach (var e in errorsToLog)
            {
                Log.Warn("Key load: " + e);
            }
            Log.Info($"Vault unlocked, {loadedCount} SSH key(s) loaded");
            Changed?.Invoke();
            Unlocked?.Invoke();

            using var copy = CopyUserKey();
            if (copy != null)
            {
                await Pin.RestoreAfterUnlockAsync(copy);
            }
        }
        finally
        {
            prepared?.Dispose();
            if (userKeyOwned)
            {
                userKey.Dispose();
            }
        }
    }

    /// <summary>Applies a fresh sync. If unlocked, re-decrypts keys with the current user key.</summary>
    public void ApplySnapshot(VaultSnapshot snapshot) => ApplySnapshotCore(snapshot, expectedGeneration: null);

    /// <summary>Applies a fresh sync only if the account generation still matches; returns false if stale.</summary>
    public bool ApplySnapshot(VaultSnapshot snapshot, long expectedGeneration) => ApplySnapshotCore(snapshot, expectedGeneration);

    private bool ApplySnapshotCore(VaultSnapshot snapshot, long? expectedGeneration)
    {
        PreparedKeys? prepared = null;
        try
        {
            while (true)
            {
                SymmetricKey? userKeyCopy = null;
                lock (_gate)
                {
                    if (_state == VaultState.LoggedOut || _account == null)
                    {
                        return false;
                    }
                    if (expectedGeneration is { } gen && _accountGeneration != gen)
                    {
                        return false;
                    }
                    if (!string.Equals(snapshot.UserId, _account.UserId, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                    if (_state == VaultState.Unlocked && _userKey != null && prepared == null)
                    {
                        userKeyCopy = CloneKey(_userKey);
                    }
                }

                if (userKeyCopy != null)
                {
                    using (userKeyCopy)
                    {
                        prepared = PrepareKeys(snapshot, userKeyCopy);
                    }
                }

                var needDecrypt = false;
                IReadOnlyList<string>? errorsToLog = null;

                lock (_storageGate)
                {
                    List<PublicKeyEntry>? publicKeysToSave = null;
                    lock (_gate)
                    {
                        if (_state == VaultState.LoggedOut || _account == null)
                        {
                            return false;
                        }
                        if (expectedGeneration is { } gen && _accountGeneration != gen)
                        {
                            return false;
                        }
                        if (!string.Equals(snapshot.UserId, _account.UserId, StringComparison.OrdinalIgnoreCase))
                        {
                            return false;
                        }
                        if (_state == VaultState.Unlocked && _userKey != null && prepared == null)
                        {
                            needDecrypt = true;
                        }
                        else
                        {
                            _snapshot = snapshot;
                            if (_state == VaultState.Unlocked && _userKey != null && prepared != null)
                            {
                                InstallPreparedKeysLocked(prepared);
                                publicKeysToSave = prepared.PublicKeys;
                                errorsToLog = prepared.Errors;
                                prepared = null;
                            }
                        }
                    }

                    if (!needDecrypt)
                    {
                        AccountStore.SaveSnapshot(snapshot);
                        if (publicKeysToSave != null)
                        {
                            AccountStore.SavePublicKeys(publicKeysToSave);
                        }
                    }
                }

                if (needDecrypt)
                {
                    continue;
                }

                if (errorsToLog != null)
                {
                    foreach (var e in errorsToLog)
                    {
                        Log.Warn("Key load: " + e);
                    }
                }
                Changed?.Invoke();
                return true;
            }
        }
        finally
        {
            prepared?.Dispose();
        }
    }

    private static PreparedKeys PrepareKeys(VaultSnapshot snapshot, SymmetricKey userKey)
    {
        var result = VaultDecryptor.DecryptSshKeys(snapshot, userKey);
        var loaded = new Dictionary<string, SshPrivateKey>(StringComparer.OrdinalIgnoreCase);
        var publicKeys = new List<PublicKeyEntry>();
        var errors = new List<string>(result.Errors);
        foreach (var item in result.Items)
        {
            try
            {
                var key = SshKeyParser.Parse(item.PrivateKeyUtf8);
                loaded[item.CipherId] = key;
                publicKeys.Add(new PublicKeyEntry
                {
                    CipherId = item.CipherId,
                    Name = item.Name,
                    KeyType = key.KeyType,
                    BlobBase64 = Convert.ToBase64String(key.PublicBlob),
                    Fingerprint = key.Fingerprint,
                });
            }
            catch (Exception ex)
            {
                errors.Add(L.T($"“{item.Name}”: 无法解析私钥 ({ex.Message})", $"\"{item.Name}\": cannot parse private key ({ex.Message})"));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(item.PrivateKeyUtf8);
            }
        }

        return new PreparedKeys(loaded, publicKeys, errors);
    }

    private void InstallPreparedKeysLocked(PreparedKeys prepared)
    {
        foreach (var old in _privateKeys.Values)
        {
            old.Dispose();
        }
        _privateKeys.Clear();
        foreach (var kv in prepared.PrivateKeys)
        {
            _privateKeys[kv.Key] = kv.Value;
        }
        prepared.PrivateKeys.Clear();
        _publicKeys = prepared.PublicKeys;
        _decryptErrors = prepared.Errors;
    }

    public PublicKeyEntry? FindPublicKey(ReadOnlySpan<byte> blob)
    {
        lock (_gate)
        {
            foreach (var k in _publicKeys)
            {
                if (blob.SequenceEqual(k.Blob))
                {
                    return k;
                }
            }
        }
        return null;
    }

    public byte[]? Sign(string cipherId, ReadOnlySpan<byte> data, uint flags)
    {
        lock (_gate)
        {
            if (_state != VaultState.Unlocked || !_privateKeys.TryGetValue(cipherId, out var key))
            {
                return null;
            }
            return key.Sign(data, flags);
        }
    }

    /// <summary>A copy of the user key for PIN/Hello enrollment; caller disposes.</summary>
    public SymmetricKey? CopyUserKey()
    {
        lock (_gate)
        {
            return _userKey == null ? null : CloneKey(_userKey);
        }
    }

    private static SymmetricKey CloneKey(SymmetricKey key)
    {
        var bytes = key.ToBytes();
        try
        {
            return new SymmetricKey(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public void Lock(string reason)
    {
        lock (_gate)
        {
            if (_state != VaultState.Unlocked)
            {
                return;
            }
            ClearSecrets();
            _state = VaultState.Locked;
        }
        Log.Info("Vault locked: " + reason);
        GC.Collect();
        Changed?.Invoke();
        LockedOrLoggedOut?.Invoke();
    }

    public void Logout()
    {
        lock (_storageGate)
        {
            lock (_gate)
            {
                _accountGeneration++;
                ClearSecrets();
                _publicKeys = [];
                _decryptErrors = [];
                _account = null;
                _snapshot = null;
                _state = VaultState.LoggedOut;
            }
            AccountStore.DeleteAccountData();
        }
        Pin.Disable();
        _ = Hello.DisableAsync();
        Log.Info("Logged out");
        Changed?.Invoke();
        LockedOrLoggedOut?.Invoke();
    }

    private void ClearSecrets()
    {
        foreach (var key in _privateKeys.Values)
        {
            key.Dispose();
        }
        _privateKeys.Clear();
        _userKey?.Dispose();
        _userKey = null;
    }
}
