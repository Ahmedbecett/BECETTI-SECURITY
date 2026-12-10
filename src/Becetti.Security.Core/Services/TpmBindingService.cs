using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Becetti.Security.Core.Models;
using System.Management;

namespace Becetti.Security.Core.Services;

/// <summary>Hardware TPM state as reported by the machine.</summary>
public sealed class TpmBindStatus
{
    /// <summary>True when a TPM instance exists on this machine.</summary>
    public bool Present { get; set; }

    /// <summary>True when the TPM is enabled, activated and the CNG platform provider opens.</summary>
    public bool Ready { get; set; }

    public bool Enabled { get; set; }
    public bool Activated { get; set; }
    public bool Owned { get; set; }
    public string Manufacturer { get; set; } = string.Empty;
    public string SpecVersion { get; set; } = string.Empty;

    /// <summary>True when "Microsoft Platform Crypto Provider" (TPM-backed keys) is usable.</summary>
    public bool ProviderAvailable { get; set; }

    public string? Error { get; set; }

    public string Summary => !Present
        ? "No TPM detected on this device."
        : !Ready
            ? $"TPM present but not ready{(Error is null ? "" : $" ({Error})")}."
            : $"TPM ready — {Manufacturer} {SpecVersion}.";
}

/// <summary>
/// Hardware-bound identity: reports the TPM state and seals secrets inside the
/// TPM-backed CNG platform provider ("Microsoft Platform Crypto Provider").
/// Sealed blobs are non-exportable — they only unwrap on THIS motherboard's
/// TPM, so a copied disk cannot decrypt them elsewhere. Every operation
/// degrades to a clear error code when no TPM is available; nothing throws.
/// </summary>
public interface ITpmBindingService
{
    Task<TpmBindStatus> GetStatusAsync(CancellationToken ct = default);

    /// <summary>Encrypts a small secret inside the TPM (max 200 bytes).</summary>
    Task<OperationResult<byte[]>> SealAsync(byte[] secret, CancellationToken ct = default);

    /// <summary>Decrypts a blob previously produced by <see cref="SealAsync"/> on this device.</summary>
    Task<OperationResult<byte[]>> UnsealAsync(byte[] sealedBlob, CancellationToken ct = default);
}

[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class TpmBindingService : ITpmBindingService
{
    private const string ProviderName = "Microsoft Platform Crypto Provider";
    private const string KeyName = "BecettiDeviceBinding";
    private const string AlgId = "RSA";
    private const int KeySize = 2048;
    private const int MaxSecretBytes = 200; // RSA-2048 PKCS#1: 256 - 11 - padding slack

    public async Task<TpmBindStatus> GetStatusAsync(CancellationToken ct = default)
    {
        var status = new TpmBindStatus();

        await Task.Run(() =>
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    @"root\cimv2", "SELECT * FROM Win32_Tpm");
                var results = searcher.Get();
                var found = false;
                foreach (ManagementObject obj in results)
                {
                    found = true;
                    status.Present = true;
                    status.Enabled = ReadWmiBool(obj, "IsEnabled_InitialValue");
                    status.Activated = ReadWmiBool(obj, "IsActivated_InitialValue");
                    status.Owned = ReadWmiBool(obj, "IsOwned_InitialValue");
                    status.Manufacturer = obj["ManufacturerIdTxt"]?.ToString() ?? string.Empty;
                    status.SpecVersion = obj["SpecVersion"]?.ToString() ?? string.Empty;
                }

                if (!found)
                    status.Present = false;
            }
            catch (Exception ex)
            {
                status.Error = ex.Message;
            }

            // Probe the CNG platform provider regardless of WMI — it is the
            // capability that actually matters for sealing.
            status.ProviderAvailable = Ncrypt.TryOpenProvider(out var handle);
            if (handle != IntPtr.Zero)
                Ncrypt.NCryptFreeObject(handle);

            status.Ready = status.Present && status.Enabled && status.Activated && status.ProviderAvailable;
        }, ct).ConfigureAwait(false);

        return status;
    }

    public async Task<OperationResult<byte[]>> SealAsync(byte[] secret, CancellationToken ct = default)
    {
        if (secret is null || secret.Length == 0)
            return OperationResult<byte[]>.Fail("Nothing to seal.", "EMPTY_SECRET");
        if (secret.Length > MaxSecretBytes)
            return OperationResult<byte[]>.Fail($"Secret too large for TPM sealing (max {MaxSecretBytes} bytes).", "SECRET_TOO_LARGE");

        return await Task.Run(() =>
        {
            IntPtr provider = IntPtr.Zero;
            IntPtr key = IntPtr.Zero;
            try
            {
                if (!Ncrypt.TryOpenProvider(out provider))
                    return OperationResult<byte[]>.Fail("TPM platform provider is not available on this device.", "TPM_UNAVAILABLE");

                if (Ncrypt.NCryptOpenKey(provider, out key, KeyName, 0, 0) != 0)
                {
                    if (Ncrypt.NCryptCreatePersistedKey(provider, out key, AlgId, KeyName, 0, 0) != 0)
                        return OperationResult<byte[]>.Fail("Could not create the TPM-bound key.", "KEY_CREATE_FAILED");

                    var length = BitConverter.GetBytes(KeySize);
                    Ncrypt.NCryptSetProperty(key, "Length", length, (uint)length.Length, 0);
                    if (Ncrypt.NCryptFinalizeKey(key, 0) != 0)
                        return OperationResult<byte[]>.Fail("Could not finalize the TPM-bound key.", "KEY_FINALIZE_FAILED");
                }

                var input = secret;
                if (Ncrypt.NCryptEncrypt(key, input, (uint)input.Length, IntPtr.Zero, null, 0, out var size, Ncrypt.PadPkcs1) != 0)
                    return OperationResult<byte[]>.Fail("TPM encryption failed.", "ENCRYPT_FAILED");

                var output = new byte[size];
                if (Ncrypt.NCryptEncrypt(key, input, (uint)input.Length, IntPtr.Zero, output, (uint)output.Length, out _, Ncrypt.PadPkcs1) != 0)
                    return OperationResult<byte[]>.Fail("TPM encryption failed.", "ENCRYPT_FAILED");

                return OperationResult<byte[]>.Ok(output, "Sealed by TPM.");
            }
            catch (Exception ex)
            {
                return OperationResult<byte[]>.Fail($"TPM seal failed: {ex.Message}", "TPM_ERROR");
            }
            finally
            {
                if (key != IntPtr.Zero)
                    Ncrypt.NCryptFreeObject(key);
                if (provider != IntPtr.Zero)
                    Ncrypt.NCryptFreeObject(provider);
            }
        }, ct).ConfigureAwait(false);
    }

    public async Task<OperationResult<byte[]>> UnsealAsync(byte[] sealedBlob, CancellationToken ct = default)
    {
        if (sealedBlob is null || sealedBlob.Length == 0)
            return OperationResult<byte[]>.Fail("Nothing to unseal.", "EMPTY_BLOB");

        return await Task.Run(() =>
        {
            IntPtr provider = IntPtr.Zero;
            IntPtr key = IntPtr.Zero;
            try
            {
                if (!Ncrypt.TryOpenProvider(out provider))
                    return OperationResult<byte[]>.Fail("TPM platform provider is not available on this device.", "TPM_UNAVAILABLE");

                if (Ncrypt.NCryptOpenKey(provider, out key, KeyName, 0, 0) != 0)
                    return OperationResult<byte[]>.Fail("No device-bound key exists on this machine.", "KEY_NOT_FOUND");

                if (Ncrypt.NCryptDecrypt(key, sealedBlob, (uint)sealedBlob.Length, IntPtr.Zero, null, 0, out var size, Ncrypt.PadPkcs1) != 0)
                    return OperationResult<byte[]>.Fail("TPM decryption failed (blob was sealed on another device?).", "DECRYPT_FAILED");

                var output = new byte[size];
                if (Ncrypt.NCryptDecrypt(key, sealedBlob, (uint)sealedBlob.Length, IntPtr.Zero, output, (uint)output.Length, out _, Ncrypt.PadPkcs1) != 0)
                    return OperationResult<byte[]>.Fail("TPM decryption failed (blob was sealed on another device?).", "DECRYPT_FAILED");

                return OperationResult<byte[]>.Ok(output, "Unsealed on this device.");
            }
            catch (Exception ex)
            {
                return OperationResult<byte[]>.Fail($"TPM unseal failed: {ex.Message}", "TPM_ERROR");
            }
            finally
            {
                if (key != IntPtr.Zero)
                    Ncrypt.NCryptFreeObject(key);
                if (provider != IntPtr.Zero)
                    Ncrypt.NCryptFreeObject(provider);
            }
        }, ct).ConfigureAwait(false);
    }

    private static bool ReadWmiBool(ManagementObject obj, string property)
    {
        try
        {
            var value = obj[property];
            return value is bool b && b;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>P/Invoke surface for the CNG key-storage API (ncrypt.dll).</summary>
    private static class Ncrypt
    {
        public const uint PadPkcs1 = 0x2;

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        public static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        public static extern int NCryptCreatePersistedKey(IntPtr hProvider, out IntPtr phKey, string pszAlgId, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        public static extern int NCryptOpenKey(IntPtr hProvider, out IntPtr phKey, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
        public static extern int NCryptSetProperty(IntPtr hObject, string pszProperty, byte[] pbInput, uint cbInput, uint dwFlags);

        [DllImport("ncrypt.dll", PreserveSig = true)]
        public static extern int NCryptFinalizeKey(IntPtr hKey, uint dwFlags);

        [DllImport("ncrypt.dll", PreserveSig = true)]
        public static extern int NCryptEncrypt(IntPtr hKey, byte[] pbInput, uint cbInput, IntPtr pPaddingInfo, byte[]? pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("ncrypt.dll", PreserveSig = true)]
        public static extern int NCryptDecrypt(IntPtr hKey, byte[] pbInput, uint cbInput, IntPtr pPaddingInfo, byte[]? pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("ncrypt.dll", PreserveSig = true)]
        public static extern int NCryptFreeObject(IntPtr hObject);

        public static bool TryOpenProvider(out IntPtr handle)
        {
            handle = IntPtr.Zero;
            try
            {
                return NCryptOpenStorageProvider(out handle, ProviderName, 0) == 0 && handle != IntPtr.Zero;
            }
            catch
            {
                handle = IntPtr.Zero;
                return false;
            }
        }
    }
}
