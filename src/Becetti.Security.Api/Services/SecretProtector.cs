using System.Security.Cryptography;
using System.Text;

namespace Becetti.Security.Api.Services;

/// <summary>
/// AES-256-GCM encryption for secrets kept in the database (connector credentials, TOTP secrets).
/// The key is supplied through configuration (MasterKey:Base64, exactly 32 bytes).
/// Protected values are stored as "v1:&lt;base64 nonce&gt;:&lt;base64 tag&gt;:&lt;base64 ciphertext&gt;".
/// </summary>
public sealed class SecretProtector
{
    private readonly byte[]? _key;

    public SecretProtector(IConfiguration configuration)
    {
        var raw = configuration["MasterKey:Base64"];
        if (string.IsNullOrWhiteSpace(raw))
            return;

        byte[] key;
        try
        {
            key = Convert.FromBase64String(raw.Trim());
        }
        catch (FormatException ex)
        {
            throw new InvalidOperationException("MasterKey:Base64 is not valid base64.", ex);
        }

        if (key.Length != 32)
            throw new InvalidOperationException("MasterKey:Base64 must decode to exactly 32 bytes.");

        _key = key;
    }

    public bool IsConfigured => _key is not null;

    public string Protect(string plaintext)
    {
        var key = RequireKey();
        var nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
        var tag = new byte[AesGcm.TagByteSizes.MaxSize];
        var plain = Encoding.UTF8.GetBytes(plaintext);
        var cipher = new byte[plain.Length];

        using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        gcm.Encrypt(nonce, plain, cipher, tag);

        return $"v1:{Convert.ToBase64String(nonce)}:{Convert.ToBase64String(tag)}:{Convert.ToBase64String(cipher)}";
    }

    public string Unprotect(string value)
    {
        var key = RequireKey();
        var parts = value.Split(':');
        if (parts.Length != 4 || parts[0] != "v1")
            throw new FormatException("The protected value is malformed.");

        var nonce = Convert.FromBase64String(parts[1]);
        var tag = Convert.FromBase64String(parts[2]);
        var cipher = Convert.FromBase64String(parts[3]);
        var plain = new byte[cipher.Length];

        using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
        gcm.Decrypt(nonce, cipher, tag, plain);

        return Encoding.UTF8.GetString(plain);
    }

    private byte[] RequireKey() =>
        _key ?? throw new InvalidOperationException("MasterKey:Base64 is not configured on this server.");
}
