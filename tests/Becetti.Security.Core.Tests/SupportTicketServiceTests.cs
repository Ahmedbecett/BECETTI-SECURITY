using Becetti.Security.Core.Services;

namespace Becetti.Security.Core.Tests;

public sealed class SupportTicketServiceTests
{
    [Theory]
    [InlineData(@"Error at C:\Users\Alice Smith\AppData\Local\BECETTI\error.log", "Error at <redacted-path>")]
    [InlineData(@"C:\Documents and Settings\alice\Desktop\private.txt", "<redacted-path>")]
    [InlineData(@"C:/Users/Alice/Documents/private.txt", "<redacted-path>")]
    [InlineData(@"D:\Personal files\private.txt", "<redacted-path>")]
    [InlineData(@"\\fileserver\profiles\Users\alice\private.txt", "<redacted-path>")]
    [InlineData("Read failed: /home/ahmed/private-folder/report.txt", "Read failed: <redacted-path>")]
    [InlineData("Read failed: /Users/ahmed/private-folder/report.txt", "Read failed: <redacted-path>")]
    public void Sanitize_RedactsAbsoluteAndProfilePaths(string input, string expected)
    {
        Assert.Equal(expected, SupportTicketService.Sanitize(input));
    }

    [Fact]
    public void Sanitize_LeavesTextWithoutPathsUnchanged()
    {
        const string input = "BECETTI SECURITY service failed with error code NET_TIMEOUT.";

        Assert.Equal(input, SupportTicketService.Sanitize(input));
    }
}
