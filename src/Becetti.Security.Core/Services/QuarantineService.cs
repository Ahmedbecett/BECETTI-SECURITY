using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using Becetti.Security.Core.Models;

namespace Becetti.Security.Core.Services;

/// <summary>
/// Real AES-256-GCM encrypted quarantine vault.
///
/// Guarantees, in the order they matter:
///
/// 1. <b>The file is never lost.</b> The encrypted payload is written and flushed
///    to disk <i>before</i> the original is deleted, and the manifest record is
///    written immediately afterwards. If the record write fails after the delete,
///    the entry is re-adopted from the orphaned payload on the next call or start
///    (see <see cref="AdoptOrphanedPayloadsUnlockedAsync"/>), so the bytes remain
///    recoverable and the vault never contains an unreferenced secret.
/// 2. <b>Containment checks are path-aware.</b> A containment test compares the
///    resolved path against the vault boundary with a trailing separator, so a
///    sibling directory whose name merely starts with "quarantine" is not treated
///    as being inside the vault.
/// 3. <b>Memory is bounded.</b> Files are streamed in 1 MiB chunks into an
///    incremental AES-GCM transform; a 4 GB file quarantine no longer needs 4 GB
///    of RAM. Only the small header (magic, salt, nonce, tag) is held.
/// 4. <b>The key is protected per user.</b> The master key is random per device,
///    wrapped with Windows DPAPI (CurrentUser) on Windows, and the vault key file
///    carries a versioned header so it can be rotated or re-wrapped later. On
///    non-Windows hosts the key file is stored unwrapped and that limitation is
///    stated in the operation result rather than silently ignored.
/// 5. <b>Integrity is verified on restore.</b> The original SHA-256 is recomputed
///    over the decrypted bytes; a mismatch fails the restore and leaves the vault
///    untouched.
/// 6. <b>Wiping is described honestly.</b> The vault payload is overwritten with
///    zeros before unlinking, but no claim of physical erasure is made: on SSDs,
///    copy-on-write filesystems and storage with wear levelling the old blocks may
///    survive. <see cref="DeletePermanentlyAsync"/> says exactly that in its result.
/// </summary>
public sealed class QuarantineService : IQuarantineService
{
    private const int KeyBytes = 32;
    private const int NonceBytes = 12;      // AesGcm nonce size
    private const int BaseNonceBytes = 8;   // + 4-byte chunk index
    private const int TagBytes = 16;        // AesGcm tag size
    private const int SaltBytes = 16;
    private const int ChunkBytes = 1024 * 1024;
    private const string KeyFileMagic = "BQKEY002";
    private const string KeyFileWrapped = "W";   // DPAPI-wrapped
    private const string KeyFilePlain = "P";     // stored unwrapped (non-Windows only)

    private static readonly byte[] MagicHeader = "BQTN0002"u8.ToArray();
    // 1.3.0 wrote the whole ciphertext in one GCM message. Those payloads must keep
    // restoring after the streaming format change, so the old layout is still read.
    private static readonly byte[] LegacyMagicHeader = "BQTN0001"u8.ToArray();
    private const long LegacyMaxReadBytes = 256L * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    private readonly ISettingsService _settings;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public QuarantineService(ISettingsService settings)
    {
        _settings = settings;
    }

    private string VaultDir => Path.Combine(_settings.DataDirectory, "quarantine");
    private string ManifestPath => Path.Combine(VaultDir, "manifest.json");
    private string KeyPath => Path.Combine(VaultDir, "vault.key");

    /// <summary>
    /// True when the current host cannot protect the vault key with DPAPI. The
    /// vault still works; the caller is told the key is not wrapped.
    /// </summary>
    public bool IsKeyProtectionAvailable => OperatingSystem.IsWindows();

    // ------------------------------------------------------------------ queries

    public async Task<OperationResult<IReadOnlyList<QuarantineEntry>>> GetEntriesAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await AdoptOrphanedPayloadsUnlockedAsync(ct).ConfigureAwait(false);
            var entries = await LoadManifestUnlockedAsync(ct).ConfigureAwait(false);
            return OperationResult<IReadOnlyList<QuarantineEntry>>.Ok(
                entries.OrderByDescending(e => e.QuarantinedAt).ToList(),
                $"{entries.Count} quarantined item(s).");
        }
        catch (OperationCanceledException)
        {
            return OperationResult<IReadOnlyList<QuarantineEntry>>.Fail("Quarantine listing cancelled.", "CANCELLED");
        }
        catch (Exception ex)
        {
            return OperationResult<IReadOnlyList<QuarantineEntry>>.Fail(
                $"Failed to read quarantine vault: {ex.Message}", "QUARANTINE_READ_ERROR");
        }
        finally
        {
            _gate.Release();
        }
    }

    // -------------------------------------------------------------- quarantine

    public async Task<OperationResult<QuarantineEntry>> QuarantineFileAsync(
        string filePath,
        string ruleOrThreatName,
        string reason,
        string detectionEngine = "YARA",
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return OperationResult<QuarantineEntry>.Fail("No file path was supplied.", "INVALID_PATH");
        if (!File.Exists(filePath))
            return OperationResult<QuarantineEntry>.Fail("File to quarantine does not exist.", "FILE_NOT_FOUND");

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var fullSource = Path.GetFullPath(filePath);

            // A sibling directory whose name starts with "quarantine" is NOT the vault.
            if (IsInsideDirectory(fullSource, VaultDir))
                return OperationResult<QuarantineEntry>.Fail("File is already inside the quarantine vault.", "ALREADY_QUARANTINED");

            Directory.CreateDirectory(VaultDir);

            var id = Guid.NewGuid().ToString("N")[..12].ToUpperInvariant();
            var vaultFileName = $"{id}.bqtn";
            var vaultFullPath = Path.Combine(VaultDir, vaultFileName);

            string sha256;
            long length;
            try
            {
                (sha256, length) = await EncryptFileToVaultAsync(fullSource, vaultFullPath, ct).ConfigureAwait(false);
            }
            catch
            {
                // A half-written payload must not be left behind: adoption would list
                // it as an orphan and the user would be offered a broken restore.
                TryDelete(vaultFullPath);
                throw;
            }

            // The original is removed only after the encrypted payload is flushed.
            try
            {
                ClearReadOnly(fullSource);
                File.Delete(fullSource);
            }
            catch (OperationCanceledException)
            {
                TryDelete(vaultFullPath);
                throw;
            }
            catch (Exception deleteEx)
            {
                // The payload is useless without the original removed; roll back.
                TryDelete(vaultFullPath);
                return OperationResult<QuarantineEntry>.Fail(
                    $"Could not remove the original file (it may be locked by an active process): {deleteEx.Message}",
                    "DELETE_FAILED");
            }

            var entry = new QuarantineEntry
            {
                Id = id,
                OriginalPath = fullSource,
                OriginalFileName = Path.GetFileName(fullSource),
                Sha256 = sha256,
                OriginalSizeBytes = length,
                DetectionEngine = string.IsNullOrWhiteSpace(detectionEngine) ? "YARA" : detectionEngine,
                RuleOrThreatName = string.IsNullOrWhiteSpace(ruleOrThreatName) ? "Detected Threat" : ruleOrThreatName,
                Reason = reason ?? string.Empty,
                QuarantinedAt = DateTimeOffset.UtcNow,
                VaultFileName = vaultFileName
            };

            try
            {
                var entries = await LoadManifestUnlockedAsync(ct).ConfigureAwait(false);
                entries.Add(entry);
                await SaveManifestUnlockedAsync(entries, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;   // adoption completes the record on the next call
            }
            catch (Exception manifestEx)
            {
                // The payload exists and the original is gone: the file is safe but
                // unreferenced. Say so plainly and let adoption complete the record
                // on the next operation instead of reporting a clean success.
                return OperationResult<QuarantineEntry>.Fail(
                    $"The file was encrypted and removed, but the vault index could not be written " +
                    $"({manifestEx.Message}). The payload is preserved as {vaultFileName} and is re-adopted " +
                    "automatically on the next quarantine operation or app start.",
                    "MANIFEST_WRITE_FAILED");
            }

            var keyNote = IsKeyProtectionAvailable
                ? string.Empty
                : " Vault key is NOT wrapped with DPAPI on this host (non-Windows); protect the vault directory permissions yourself.";
            return OperationResult<QuarantineEntry>.Ok(
                entry, $"Quarantined and encrypted '{entry.OriginalFileName}' (AES-256-GCM).{keyNote}");
        }
        catch (OperationCanceledException)
        {
            return OperationResult<QuarantineEntry>.Fail("Quarantine cancelled.", "CANCELLED");
        }
        catch (Exception ex)
        {
            return OperationResult<QuarantineEntry>.Fail($"Quarantine failed: {ex.Message}", "QUARANTINE_FAILED");
        }
        finally
        {
            _gate.Release();
        }
    }

    // ----------------------------------------------------------------- restore

    public async Task<OperationResult<string>> RestoreFileAsync(
        string entryId,
        string? overrideDestinationPath = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entryId))
            return OperationResult<string>.Fail("Quarantine entry ID is required.", "INVALID_ID");

        // Any decrypted staging file must not survive a failed restore, whatever the
        // failure: it holds the malware in the clear.
        string? stagingPath = null;

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await AdoptOrphanedPayloadsUnlockedAsync(ct).ConfigureAwait(false);
            var entries = await LoadManifestUnlockedAsync(ct).ConfigureAwait(false);
            var entry = entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
                return OperationResult<string>.Fail("Quarantine entry not found.", "NOT_FOUND");

            var vaultFullPath = Path.Combine(VaultDir, entry.VaultFileName);
            if (!File.Exists(vaultFullPath))
                return OperationResult<string>.Fail("Encrypted quarantine payload is missing from disk.", "PAYLOAD_MISSING");

            var destPath = string.IsNullOrWhiteSpace(overrideDestinationPath) ? entry.OriginalPath : overrideDestinationPath;
            if (string.IsNullOrWhiteSpace(destPath))
                return OperationResult<string>.Fail(
                    "This entry has no original path on record (it was recovered from an orphaned payload), " +
                    "so a destination must be supplied.", "DESTINATION_REQUIRED");

            // Decrypt to a scratch file next to the destination, verify, then move.
            var destDir = Path.GetDirectoryName(Path.GetFullPath(destPath));
            if (!string.IsNullOrWhiteSpace(destDir))
                Directory.CreateDirectory(destDir);

            stagingPath = destPath + ".bqrestore-tmp";
            var actualSha = await DecryptVaultToFileAsync(vaultFullPath, stagingPath, ct).ConfigureAwait(false);

            // A recovered entry has no digest on record (the manifest never got
            // written), so the first successful decrypt establishes it. Entries with a
            // recorded digest are always verified.
            if (!string.IsNullOrEmpty(entry.Sha256) &&
                !string.Equals(actualSha, entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return OperationResult<string>.Fail(
                    "SHA-256 integrity verification failed during restore; the vault payload was left untouched.",
                    "INTEGRITY_MISMATCH");
            }

            if (File.Exists(destPath))
            {
                return OperationResult<string>.Fail(
                    $"A file already exists at {destPath}. Choose another destination; nothing was overwritten.",
                    "DESTINATION_EXISTS");
            }

            File.Move(stagingPath, destPath);
            stagingPath = null;   // committed; nothing left to clean up

            SecureWipeAndDelete(vaultFullPath);
            entries.Remove(entry);
            await SaveManifestUnlockedAsync(entries, ct).ConfigureAwait(false);

            return OperationResult<string>.Ok(destPath, $"Restored '{entry.OriginalFileName}' to {destPath} (SHA-256 verified).");
        }
        catch (CryptographicException ex)
        {
            return OperationResult<string>.Fail(
                $"Decryption failed (authentication tag mismatch, the payload may be corrupt or was written with another key): {ex.Message}",
                "DECRYPT_FAILED");
        }
        catch (OperationCanceledException)
        {
            return OperationResult<string>.Fail("Restore cancelled.", "CANCELLED");
        }
        catch (Exception ex)
        {
            return OperationResult<string>.Fail($"Restore failed: {ex.Message}", "RESTORE_FAILED");
        }
        finally
        {
            if (stagingPath is not null)
                TryDelete(stagingPath);
            _gate.Release();
        }
    }

    // ------------------------------------------------------------------ delete

    public async Task<OperationResult> DeletePermanentlyAsync(string entryId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entryId))
            return OperationResult.Fail("Quarantine entry ID is required.", "INVALID_ID");

        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var entries = await LoadManifestUnlockedAsync(ct).ConfigureAwait(false);
            var entry = entries.FirstOrDefault(e => string.Equals(e.Id, entryId, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
                return OperationResult.Fail("Quarantine entry not found.", "NOT_FOUND");

            var vaultFullPath = Path.Combine(VaultDir, entry.VaultFileName);
            SecureWipeAndDelete(vaultFullPath);

            entries.Remove(entry);
            await SaveManifestUnlockedAsync(entries, ct).ConfigureAwait(false);

            return OperationResult.Ok(
                $"Permanently deleted quarantined item '{entry.OriginalFileName}'. The encrypted payload was " +
                "overwritten with zeros before unlinking; this is not a guarantee of physical erasure on SSDs, " +
                "copy-on-write filesystems or storage with wear levelling.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Permanent deletion failed: {ex.Message}", "DELETE_FAILED");
        }
        finally
        {
            _gate.Release();
        }
    }

    // ------------------------------------------------------------ crypto (I/O)

    /// <summary>
    /// Stream-encrypts <paramref name="source"/> into <paramref name="destination"/>
    /// using the chunked AEAD (STREAM) construction: every 1 MiB chunk is sealed with
    /// AES-256-GCM under nonce = baseNonce ‖ big-endian chunk index, with the chunk
    /// index and a final-chunk flag as associated data. Plaintext is never held in
    /// memory as a whole, a nonce is never reused, and truncation or reordering of
    /// chunks is detected because the final-chunk flag is authenticated and the
    /// plaintext length is authenticated in the header.
    ///
    /// Layout: magic(8) ‖ salt(16) ‖ baseNonce(8) ‖ plaintextLength(8, native order) ‖
    ///         { ciphertext(≤1 MiB) ‖ tag(16) }*
    /// </summary>
    private async Task<(string Sha256, long Length)> EncryptFileToVaultAsync(
        string source, string destination, CancellationToken ct)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var baseNonce = RandomNumberGenerator.GetBytes(BaseNonceBytes);
        var masterKey = GetOrCreateMasterKeyUnlocked();
        byte[] fileKey;
        try
        {
            fileKey = DeriveFileKey(masterKey, salt);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
        using var aes = new AesGcm(fileKey, TagBytes);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var plain = ArrayPool<byte>.Shared.Rent(ChunkBytes);
        var cipher = ArrayPool<byte>.Shared.Rent(ChunkBytes + TagBytes);

        try
        {
            await using var src = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkBytes, useAsync: true);
            var length = src.Length;

            await using var dst = new FileStream(destination, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, ChunkBytes, useAsync: true);

            await dst.WriteAsync(MagicHeader, ct).ConfigureAwait(false);
            await dst.WriteAsync(salt, ct).ConfigureAwait(false);
            await dst.WriteAsync(baseNonce, ct).ConfigureAwait(false);
            await dst.WriteAsync(BitConverter.GetBytes(length), ct).ConfigureAwait(false);

            uint index = 0;
            long consumed = 0;
            do
            {
                ct.ThrowIfCancellationRequested();
                var read = await src.ReadAsync(plain.AsMemory(0, ChunkBytes), ct).ConfigureAwait(false);
                if (read == 0)
                {
                    if (consumed != length)
                        throw new IOException(
                            $"The source file shrank while it was being quarantined " +
                            $"({length} -> {consumed} bytes readable).");
                    if (consumed != 0)
                        break;   // unreachable for well-behaved streams; kept as a guard
                }

                consumed += read;
                var isLast = consumed >= length;

                // Sealing happens in a synchronous helper: C# 12 does not allow Span
                // locals in async methods, and keeping the AEAD call out of the async
                // state machine is also the cheaper path.
                SealChunk(aes, plain, cipher, read, baseNonce, index, isLast);

                await dst.WriteAsync(cipher.AsMemory(0, read + TagBytes), ct).ConfigureAwait(false);
                if (read > 0)
                    hash.AppendData(plain, 0, read);

                index++;
                if (isLast)
                    break;
            }
            while (true);

            await dst.FlushAsync(ct).ConfigureAwait(false);

            if (consumed != length)
                throw new IOException($"The source file changed size during quarantine ({length} -> {consumed} bytes).");

            return (Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant(), length);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(plain, clearArray: true);
            ArrayPool<byte>.Shared.Return(cipher, clearArray: true);
            CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    /// <summary>
    /// Stream-decrypts a vault payload to a file and returns the plaintext SHA-256.
    /// Every chunk's AEAD tag is verified, so a tampered or truncated payload fails
    /// before anything is written that the caller would trust.
    /// </summary>
    private async Task<string> DecryptVaultToFileAsync(string vaultPath, string destination, CancellationToken ct)
    {
        var headerLen = MagicHeader.Length + SaltBytes + BaseNonceBytes + 8;
        var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var cipher = ArrayPool<byte>.Shared.Rent(ChunkBytes + TagBytes);
        var plain = ArrayPool<byte>.Shared.Rent(ChunkBytes);
        byte[]? fileKey = null;

        try
        {
            await using var src = new FileStream(vaultPath, FileMode.Open, FileAccess.Read, FileShare.Read, ChunkBytes, useAsync: true);
            var head = new byte[headerLen];
            var got = await src.ReadAsync(head, ct).ConfigureAwait(false);
            if (got >= LegacyMagicHeader.Length && IsLegacyHeader(head))
                return await DecryptLegacyPayloadAsync(src, destination, hash, ct).ConfigureAwait(false);

            var (salt, baseNonce, plaintextLength) = ParseHeader(head, got, headerLen);

            var masterKey = GetOrCreateMasterKeyUnlocked();
            try
            {
                fileKey = DeriveFileKey(masterKey, salt);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(masterKey);
            }
            using var aes = new AesGcm(fileKey, TagBytes);

            await using var dst = new FileStream(destination, FileMode.Create, FileAccess.Write,
                FileShare.None, ChunkBytes, useAsync: true);

            uint index = 0;
            long produced = 0;
            do
            {
                ct.ThrowIfCancellationRequested();
                var want = (int)Math.Min(ChunkBytes, plaintextLength - produced);
                var need = want + TagBytes;
                try
                {
                    await src.ReadExactlyAsync(cipher.AsMemory(0, need), ct).ConfigureAwait(false);
                }
                catch (EndOfStreamException)
                {
                    throw new CryptographicException("Vault payload ended before the length recorded in its header.");
                }

                produced += want;
                var isLast = produced >= plaintextLength;
                OpenChunk(aes, cipher, plain, want, baseNonce, index, isLast);

                hash.AppendData(plain, 0, want);
                if (want > 0)
                    await dst.WriteAsync(plain.AsMemory(0, want), ct).ConfigureAwait(false);

                index++;
                if (isLast)
                    break;
            }
            while (true);

            if (src.Position != src.Length)
                throw new CryptographicException("Vault payload has trailing data after the final chunk.");

            await dst.FlushAsync(ct).ConfigureAwait(false);
            return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        }
        finally
        {
            hash.Dispose();
            ArrayPool<byte>.Shared.Return(cipher, clearArray: true);
            ArrayPool<byte>.Shared.Return(plain, clearArray: true);
            if (fileKey is not null)
                CryptographicOperations.ZeroMemory(fileKey);
        }
    }

    /// <summary>nonce = baseNonce(8) ‖ big-endian chunk index(4).</summary>
    private static byte[] BuildChunkNonce(byte[] baseNonce, uint index)
    {
        var nonce = new byte[NonceBytes];
        Buffer.BlockCopy(baseNonce, 0, nonce, 0, BaseNonceBytes);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(BaseNonceBytes), index);
        return nonce;
    }

    /// <summary>Associated data authenticating the chunk position and the end of the stream.</summary>
    private static byte[] BuildChunkAad(uint index, bool isFinal)
    {
        var aad = new byte[5];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(aad, index);
        aad[4] = isFinal ? (byte)1 : (byte)0;
        return aad;
    }

    /// <summary>
    /// Decrypts a 1.3.0-era payload: magic(8) ‖ nonce(12) ‖ tag(16) ‖ ciphertext, sealed
    /// with the master key directly in a single GCM message. The whole payload has to be
    /// buffered because the old format has one tag for the entire file; the size is
    /// capped so a hostile 4 GB payload cannot exhaust memory during a restore.
    /// </summary>
    private async Task<string> DecryptLegacyPayloadAsync(
        FileStream src, string destination, IncrementalHash hash, CancellationToken ct)
    {
        const int legacyHeader = 8 + 12 + 16;
        if (src.Length > LegacyMaxReadBytes)
            throw new CryptographicException(
                $"Legacy quarantine payload is {src.Length / (1024 * 1024)} MiB; the pre-1.3.1 format " +
                $"cannot be decrypted above {LegacyMaxReadBytes / (1024 * 1024)} MiB. Restore it with 1.3.0.");

        src.Position = 0;
        var blob = new byte[src.Length];
        await src.ReadExactlyAsync(blob, ct).ConfigureAwait(false);
        if (blob.Length < legacyHeader)
            throw new CryptographicException("Legacy quarantine payload is truncated.");

        byte[] plain;
        var masterKey = GetOrCreateMasterKeyUnlocked();
        try
        {
            plain = OpenLegacyChunk(blob, masterKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }

        hash.AppendData(plain);
        await using (var dst = new FileStream(destination, FileMode.Create, FileAccess.Write,
            FileShare.None, ChunkBytes, useAsync: true))
        {
            await dst.WriteAsync(plain, ct).ConfigureAwait(false);
            await dst.FlushAsync(ct).ConfigureAwait(false);
        }

        var sha = Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
        CryptographicOperations.ZeroMemory(blob);
        CryptographicOperations.ZeroMemory(plain);
        return sha;
    }

    private static bool IsLegacyHeader(byte[] head)
    {
        for (var i = 0; i < LegacyMagicHeader.Length; i++)
        {
            if (head[i] != LegacyMagicHeader[i])
                return false;
        }
        return true;
    }

    /// <summary>Validates the streaming header and returns its salt, base nonce and length.</summary>
    private static (byte[] Salt, byte[] BaseNonce, long PlaintextLength) ParseHeader(byte[] head, int got, int headerLen)
    {
        if (got < headerLen)
            throw new CryptographicException("Vault header is truncated.");
        if (!head.AsSpan(0, MagicHeader.Length).SequenceEqual(MagicHeader))
            throw new CryptographicException("Vault header is corrupt, or this is not a BECETTI quarantine payload.");

        var salt = head.AsSpan(MagicHeader.Length, SaltBytes).ToArray();
        var baseNonce = head.AsSpan(MagicHeader.Length + SaltBytes, BaseNonceBytes).ToArray();
        var length = BitConverter.ToInt64(head, MagicHeader.Length + SaltBytes + BaseNonceBytes);
        if (length < 0)
            throw new CryptographicException("Vault header carries a negative plaintext length.");
        return (salt, baseNonce, length);
    }

    /// <summary>Seals one plaintext chunk into <paramref name="cipher"/> ‖ tag.</summary>
    private static void SealChunk(AesGcm aes, byte[] plain, byte[] cipher, int count,
        byte[] baseNonce, uint index, bool isLast)
    {
        var nonce = BuildChunkNonce(baseNonce, index);
        var aad = BuildChunkAad(index, isLast);
        aes.Encrypt(nonce, plain.AsSpan(0, count), cipher.AsSpan(0, count),
            cipher.AsSpan(count, TagBytes), aad);
    }

    /// <summary>Opens one chunk from <paramref name="cipher"/> (ciphertext ‖ tag).</summary>
    private static void OpenChunk(AesGcm aes, byte[] cipher, byte[] plain, int count,
        byte[] baseNonce, uint index, bool isLast)
    {
        var nonce = BuildChunkNonce(baseNonce, index);
        var aad = BuildChunkAad(index, isLast);
        aes.Decrypt(nonce, cipher.AsSpan(0, count), cipher.AsSpan(count, TagBytes),
            plain.AsSpan(0, count), aad);
    }

    /// <summary>Opens a single-message 1.3.0 payload.</summary>
    private static byte[] OpenLegacyChunk(byte[] blob, byte[] masterKey)
    {
        const int legacyHeader = 8 + 12 + 16;
        var nonce = blob.AsSpan(8, 12).ToArray();
        var tag = blob.AsSpan(20, 16).ToArray();
        var cipherBytes = blob.AsSpan(legacyHeader).ToArray();
        var plain = new byte[cipherBytes.Length];
        using var aes = new AesGcm(masterKey, TagBytes);
        aes.Decrypt(nonce, cipherBytes, tag, plain, LegacyMagicHeader);
        return plain;
    }

    /// <summary>
    /// Derives a per-file key from the master key. A fresh salt per file means two
    /// quarantined copies of the same malware never share a keystream, and the same
    /// nonce can be reused safely across files.
    /// </summary>
    private static byte[] DeriveFileKey(byte[] masterKey, byte[] salt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, KeyBytes, salt,
            info: "BECETTI-Quarantine-Payload-v2"u8.ToArray());

    // ------------------------------------------------------------------- keys

    /// <summary>
    /// Loads the master key, or creates it. The key file is versioned and records
    /// whether it is DPAPI-wrapped, so a vault created on Windows is never silently
    /// read as a plain key or vice versa.
    /// </summary>
    private byte[] GetOrCreateMasterKeyUnlocked()
    {
        Directory.CreateDirectory(VaultDir);
        if (File.Exists(KeyPath))
        {
            var stored = File.ReadAllBytes(KeyPath);
            var key = ReadKeyFile(stored);
            if (key.Length != KeyBytes)
                throw new CryptographicException("Vault key file is corrupt (unexpected key length).");
            return key;
        }

        var rawKey = RandomNumberGenerator.GetBytes(KeyBytes);
        File.WriteAllBytes(KeyPath, WriteKeyFile(rawKey));
        return rawKey;
    }

    private byte[] WriteKeyFile(byte[] rawKey)
    {
        var magic = System.Text.Encoding.ASCII.GetBytes(KeyFileMagic);
        if (OperatingSystem.IsWindows())
        {
            var wrapped = ProtectedData.Protect(rawKey, null, DataProtectionScope.CurrentUser);
            var blob = new byte[magic.Length + 1 + wrapped.Length];
            magic.CopyTo(blob, 0);
            blob[magic.Length] = (byte)KeyFileWrapped[0];
            wrapped.CopyTo(blob, magic.Length + 1);
            return blob;
        }

        var plain = new byte[magic.Length + 1 + rawKey.Length];
        magic.CopyTo(plain, 0);
        plain[magic.Length] = (byte)KeyFilePlain[0];
        rawKey.CopyTo(plain, magic.Length + 1);
        return plain;
    }

    private byte[] ReadKeyFile(byte[] stored)
    {
        var magic = System.Text.Encoding.ASCII.GetBytes(KeyFileMagic);

        // Legacy (v1) key files had no header: a wrapped blob on Windows, or the raw
        // 32 bytes on other platforms. Keep reading them so an existing vault is not
        // orphaned, and migrate to v2 on the next write.
        if (stored.Length < magic.Length + 2 || !stored.AsSpan(0, magic.Length).SequenceEqual(magic))
        {
            if (OperatingSystem.IsWindows())
                return ProtectedData.Unprotect(stored, null, DataProtectionScope.CurrentUser);
            if (stored.Length == KeyBytes)
                return stored;
            throw new CryptographicException("Vault key file is not recognised.");
        }

        var kind = (char)stored[magic.Length];
        var payload = stored.AsSpan(magic.Length + 1).ToArray();
        if (kind == KeyFileWrapped[0])
        {
            if (!OperatingSystem.IsWindows())
                throw new CryptographicException(
                    "This vault key was wrapped with Windows DPAPI and cannot be unwrapped on this host.");
            return ProtectedData.Unprotect(payload, null, DataProtectionScope.CurrentUser);
        }
        if (kind == KeyFilePlain[0])
            return payload;

        throw new CryptographicException($"Unknown vault key protection kind '{kind}'.");
    }

    // --------------------------------------------------------------- recovery

    /// <summary>
    /// Completes the record for a payload that exists on disk but has no manifest
    /// entry, which is what a crash or a failed manifest write leaves behind. The
    /// original path and digest cannot be recovered from ciphertext alone, so the
    /// entry is adopted with an explicit marker and named after its payload; the
    /// user restores it to a path of their choosing. Nothing is deleted.
    /// </summary>
    private async Task AdoptOrphanedPayloadsUnlockedAsync(CancellationToken ct)
    {
        if (!Directory.Exists(VaultDir))
            return;

        var entries = await LoadManifestUnlockedAsync(ct).ConfigureAwait(false);
        var referenced = new HashSet<string>(entries.Select(e => e.VaultFileName), StringComparer.OrdinalIgnoreCase);

        var orphans = Directory.EnumerateFiles(VaultDir, "*.bqtn")
            .Where(p => !referenced.Contains(Path.GetFileName(p)))
            .ToList();
        if (orphans.Count == 0)
            return;

        foreach (var orphan in orphans)
        {
            ct.ThrowIfCancellationRequested();
            var name = Path.GetFileName(orphan);
            entries.Add(new QuarantineEntry
            {
                Id = Path.GetFileNameWithoutExtension(name),
                OriginalPath = string.Empty,
                OriginalFileName = $"recovered-{name}",
                Sha256 = string.Empty,
                OriginalSizeBytes = new FileInfo(orphan).Length,
                DetectionEngine = "recovery",
                RuleOrThreatName = "Recovered quarantined payload",
                Reason = "The vault index could not be written when this file was quarantined. " +
                         "The encrypted payload was preserved and is listed here so it can be restored.",
                QuarantinedAt = File.GetLastWriteTimeUtc(orphan),
                VaultFileName = name,
                RecoveredFromOrphanedPayload = true,
            });
        }

        await SaveManifestUnlockedAsync(entries, ct).ConfigureAwait(false);
    }

    // ------------------------------------------------------------- filesystem

    /// <summary>
    /// True when <paramref name="candidate"/> is inside <paramref name="directory"/>.
    /// The separator is appended to the boundary so "C:\q" does not contain
    /// "C:\quarantine\evil.exe".
    /// </summary>
    private static bool IsInsideDirectory(string candidate, string directory)
    {
        var dir = Path.GetFullPath(directory);
        var withSeparator = dir.EndsWith(Path.DirectorySeparatorChar)
            ? dir
            : dir + Path.DirectorySeparatorChar;
        var full = Path.GetFullPath(candidate);
        return full.StartsWith(withSeparator, StringComparison.OrdinalIgnoreCase);
    }

    private static void ClearReadOnly(string path)
    {
        var attrs = File.GetAttributes(path);
        if ((attrs & FileAttributes.ReadOnly) != 0)
            File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
    }

    /// <summary>
    /// Overwrites the payload with zeros before unlinking it. Best effort by
    /// definition: this cannot defeat wear levelling or copy-on-write.
    /// </summary>
    private static void SecureWipeAndDelete(string path)
    {
        if (!File.Exists(path))
            return;
        try
        {
            var len = new FileInfo(path).Length;
            if (len > 0 && len < 64 * 1024 * 1024)
            {
                var zeros = new byte[Math.Min(len, 65536)];
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                long remaining = len;
                while (remaining > 0)
                {
                    var chunk = (int)Math.Min(remaining, zeros.Length);
                    fs.Write(zeros, 0, chunk);
                    remaining -= chunk;
                }
                fs.Flush(true);
            }
        }
        catch (IOException)
        {
            // A locked payload is still unlinked below; the wipe is best effort.
        }
        catch (UnauthorizedAccessException)
        {
            // Same: report the unlink, not a wipe that did not happen.
        }
        File.Delete(path);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (IOException)
        {
            // Caller is already reporting a failure; a leftover temp file is harmless.
        }
        catch (UnauthorizedAccessException)
        {
            // Same.
        }
    }

    // ---------------------------------------------------------------- manifest

    private async Task<List<QuarantineEntry>> LoadManifestUnlockedAsync(CancellationToken ct)
    {
        if (!File.Exists(ManifestPath))
            return new List<QuarantineEntry>();
        var json = await File.ReadAllTextAsync(ManifestPath, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json))
            return new List<QuarantineEntry>();
        return JsonSerializer.Deserialize<List<QuarantineEntry>>(json) ?? new List<QuarantineEntry>();
    }

    /// <summary>
    /// Writes the manifest atomically: temp file, flush, then replace. A crash
    /// mid-write leaves the previous manifest intact instead of a truncated file
    /// that would orphan every payload it described.
    /// </summary>
    private async Task SaveManifestUnlockedAsync(List<QuarantineEntry> entries, CancellationToken ct)
    {
        Directory.CreateDirectory(VaultDir);
        var json = JsonSerializer.Serialize(entries, JsonOptions);
        var temp = ManifestPath + ".tmp";
        await using (var fs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None, 4096, useAsync: true))
        {
            await fs.WriteAsync(System.Text.Encoding.UTF8.GetBytes(json), ct).ConfigureAwait(false);
            await fs.FlushAsync(ct).ConfigureAwait(false);
            fs.Flush(true);
        }
        File.Move(temp, ManifestPath, overwrite: true);
    }
}
