using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

public sealed class SupportTicketServiceTests
{
    [Theory]
    [InlineData(@"Error at C:\Users\Alice Smith\AppData\Local\BECETTI\error.log", "Error at <redacted-path>")]
    [InlineData(@"C:\Documents and Settings\alice\Desktop\private.txt", "<redacted-path>")]
    [InlineData("Read failed: /home/ahmed/private-folder/report.txt", "Read failed: <redacted-path>")]
    public void Sanitize_RedactsPersonalProfilePaths(string input, string expected)
    {
        Assert.Equal(expected, SupportTicketService.Sanitize(input));
    }

    [Fact]
    public void Sanitize_LeavesNonProfileSystemPathsUnchanged()
    {
        const string input = @"C:\Program Files\BECETTI SECURITY\logs\security.log";

        Assert.Equal(input, SupportTicketService.Sanitize(input));
    }
}
