using System.Buffers.Binary;
using System.Net.Mail;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Becetti.Security.Api.Services;

/// <summary>
/// RFC 6238 time-based one-time passwords (HMAC-SHA1, 6 digits, 30-second step) for console
/// multi-factor authentication. Compatible with Microsoft Authenticator, Google Authenticator
/// and any other standard TOTP application.
/// </summary>
public static class TotpService
{
    private const int StepSeconds = 30;
    private const int Digits = 6;
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string GenerateSecret() => Base32Encode(RandomNumberGenerator.GetBytes(20));

    public static string OtpAuthUri(string secretBase32, string email, string issuer = "BECETTI SECURITY") =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(email)}" +
        $"?secret={secretBase32}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={StepSeconds}";

    public static string CurrentCode(string secretBase32, DateTimeOffset now)
    {
        var counter = now.ToUnixTimeSeconds() / StepSeconds;
        var bytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(bytes, counter);

        var hash = HMACSHA1.HashData(Base32Decode(secretBase32), bytes);
        var offset = hash[^1] & 0x0F;
        var value = ((hash[offset] & 0x7F) << 24) |
                    ((hash[offset + 1] & 0xFF) << 16) |
                    ((hash[offset + 2] & 0xFF) << 8) |
                    (hash[offset + 3] & 0xFF);
        return (value % 1_000_000).ToString($"D{Digits}");
    }

    /// <summary>Accepts the current step and the one before and after it (clock drift).</summary>
    public static bool Verify(string secretBase32, string? code, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(code))
            return false;
        var trimmed = code.Trim().Replace(" ", string.Empty);
        if (trimmed.Length != Digits || !trimmed.All(char.IsDigit))
            return false;

        foreach (var offset in new[] { -1, 0, 1 })
        {
            var expected = CurrentCode(secretBase32, now.AddSeconds(offset * StepSeconds));
            if (CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(trimmed)))
                return true;
        }

        return false;
    }

    private static string Base32Encode(byte[] data)
    {
        var builder = new StringBuilder((data.Length + 4) / 5 * 8);
        for (var i = 0; i < data.Length; i += 5)
        {
            var chunk = data.Skip(i).Take(5).ToArray();
            var bits = 0;
            var bitCount = 0;
            foreach (var b in chunk)
            {
                bits = (bits << 8) | b;
                bitCount += 8;
                while (bitCount >= 5)
                {
                    bitCount -= 5;
                    builder.Append(Base32Alphabet[(bits >> bitCount) & 0x1F]);
                }
            }

            if (bitCount > 0)
                builder.Append(Base32Alphabet[(bits << (5 - bitCount)) & 0x1F]);
        }

        return builder.ToString();
    }

    private static byte[] Base32Decode(string value)
    {
        var clean = value.Trim().TrimEnd('=').ToUpperInvariant();
        var bytes = new List<byte>();
        var bits = 0;
        var bitCount = 0;
        foreach (var c in clean)
        {
            var index = Base32Alphabet.IndexOf(c);
            if (index < 0)
                throw new FormatException("The secret is not valid Base32.");
            bits = (bits << 5) | index;
            bitCount += 5;
            if (bitCount >= 8)
            {
                bitCount -= 8;
                bytes.Add((byte)((bits >> bitCount) & 0xFF));
            }
        }

        return bytes.ToArray();
    }
}

/// <summary>Sends account e-mail (password reset, address verification).</summary>
public interface IEmailSender
{
    bool IsConfigured { get; }

    /// <summary>Returns true only when the message was handed to the SMTP server.</summary>
    Task<bool> SendAsync(string to, string subject, string body, CancellationToken ct);
}

/// <summary>
/// SMTP sender configured through environment variables
/// (Smtp__Host, Smtp__Port, Smtp__Username, Smtp__Password, Smtp__From, Smtp__UseTls).
/// When it is not configured, callers must say so instead of pretending an e-mail was sent.
/// </summary>
public sealed class SmtpEmailSender : IEmailSender
{
    private readonly IConfiguration _configuration;

    public SmtpEmailSender(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public bool IsConfigured =>
        !string.IsNullOrWhiteSpace(_configuration["Smtp:Host"]) &&
        !string.IsNullOrWhiteSpace(_configuration["Smtp:From"]);

    public async Task<bool> SendAsync(string to, string subject, string body, CancellationToken ct)
    {
        if (!IsConfigured)
            return false;

        var host = _configuration["Smtp:Host"]!;
        var port = int.TryParse(_configuration["Smtp:Port"], out var configured) && configured > 0 ? configured : 587;
        var username = _configuration["Smtp:Username"];
        var password = _configuration["Smtp:Password"];
        var useTls = !string.Equals(_configuration["Smtp:UseTls"], "false", StringComparison.OrdinalIgnoreCase);

        using var message = new MailMessage(_configuration["Smtp:From"]!, to, subject, body) { IsBodyHtml = false };
        using var client = new SmtpClient(host, port) { EnableSsl = useTls };
        if (!string.IsNullOrWhiteSpace(username))
            client.Credentials = new System.Net.NetworkCredential(username, password);

        try
        {
            await client.SendMailAsync(message, ct);
            return true;
        }
        catch (Exception ex) when (ex is SmtpException or InvalidOperationException or IOException or SocketException)
        {
            return false;
        }
    }
}
