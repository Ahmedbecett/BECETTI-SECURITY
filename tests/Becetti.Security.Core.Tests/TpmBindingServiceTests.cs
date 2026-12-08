using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

/// <summary>
/// TPM binding coverage. CI runners may or may not expose a TPM, so every
/// assertion is written against BOTH branches: ready machines must complete a
/// real seal/unseal round-trip, and TPM-less machines must fail cleanly with
/// documented error codes — never throw.
/// </summary>
public sealed class TpmBindingServiceTests
{
    [Fact]
    public async Task GetStatus_NeverThrows_AndIsSelfConsistent()
    {
        var service = new TpmBindingService();
        var status = await service.GetStatusAsync();

        // A machine without TPM must still produce a usable status object.
        Assert.False(string.IsNullOrWhiteSpace(status.Summary));
        if (status.Ready)
        {
            Assert.True(status.Present);
            Assert.True(status.ProviderAvailable);
        }
        else
        {
            Assert.True(!status.Present || !status.Enabled || !status.Activated || !status.ProviderAvailable);
        }
    }

    [Fact]
    public async Task SealUnseal_BehavesAccordingToHardwareAvailability()
    {
        var service = new TpmBindingService();
        var status = await service.GetStatusAsync();
        var secret = "device-bound-secret"u8.ToArray();

        var sealedResult = await service.SealAsync(secret);

        if (!status.Ready)
        {
            // No usable TPM → clean, coded failure (never an exception).
            Assert.False(sealedResult.Success);
            Assert.NotNull(sealedResult.ErrorCode);
            return;
        }

        Assert.True(sealedResult.Success, sealedResult.Message);
        Assert.NotNull(sealedResult.Value);
        Assert.NotEqual(secret, sealedResult.Value); // ciphertext, not plaintext

        var unsealed = await service.UnsealAsync(sealedResult.Value!);
        Assert.True(unsealed.Success, unsealed.Message);
        Assert.Equal(secret, unsealed.Value);
    }

    [Fact]
    public async Task Seal_RejectsOversizedAndEmptySecrets()
    {
        var service = new TpmBindingService();

        var empty = await service.SealAsync(Array.Empty<byte>());
        Assert.False(empty.Success);
        Assert.Equal("EMPTY_SECRET", empty.ErrorCode);

        var huge = await service.SealAsync(new byte[512]);
        Assert.False(huge.Success);
        Assert.Equal("SECRET_TOO_LARGE", huge.ErrorCode);

        var emptyBlob = await service.UnsealAsync(Array.Empty<byte>());
        Assert.False(emptyBlob.Success);
        Assert.Equal("EMPTY_BLOB", emptyBlob.ErrorCode);
    }

    [Fact]
    public async Task Unseal_OfForeignBlob_FailsCleanlyWhenTpmReady()
    {
        var service = new TpmBindingService();
        var status = await service.GetStatusAsync();
        if (!status.Ready)
            return; // nothing to unseal against without hardware

        var garbage = new byte[256];
        Random.Shared.NextBytes(garbage);
        var result = await service.UnsealAsync(garbage);

        Assert.False(result.Success);
        Assert.NotNull(result.ErrorCode);
    }
}
