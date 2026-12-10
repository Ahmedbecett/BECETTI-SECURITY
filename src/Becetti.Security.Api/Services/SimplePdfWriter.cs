using System.Text;

namespace Becetti.Security.Api.Services;

/// <summary>
/// Minimal PDF 1.4 writer for text reports: one built-in Helvetica font, fixed line layout, as
/// many pages as the text needs. No external library, no images, no scripting - the output is
/// plain text on paper that any PDF reader opens.
/// </summary>
public static class SimplePdfWriter
{
    private const int LinesPerPage = 52;
    private const int MaxLineLength = 104;

    public static byte[] Write(string title, IEnumerable<string> lines)
    {
        var wrapped = new List<string>();
        foreach (var line in lines)
        {
            if (string.IsNullOrEmpty(line))
            {
                wrapped.Add(string.Empty);
                continue;
            }

            for (var start = 0; start < line.Length; start += MaxLineLength)
                wrapped.Add(line.Substring(start, Math.Min(MaxLineLength, line.Length - start)));
        }

        var pages = new List<string>();
        for (var start = 0; start < wrapped.Count || pages.Count == 0; start += LinesPerPage)
        {
            var builder = new StringBuilder();
            builder.Append("BT\n/F1 9 Tf\n40 790 Td\n11 TL\n");
            var pageLines = wrapped.Skip(start).Take(LinesPerPage).ToList();
            for (var i = 0; i < pageLines.Count; i++)
            {
                if (i == 0)
                    builder.Append('(').Append(Escape(pageLines[i])).Append(") Tj\n");
                else
                    builder.Append("T* (").Append(Escape(pageLines[i])).Append(") Tj\n");
            }

            builder.Append("ET\n");
            pages.Add(builder.ToString());
        }

        // Object numbering: 1 catalog, 2 pages, 3 font, then (page, content) pairs.
        var objects = new List<byte[]>();
        var pageObjectIds = new List<int>();
        for (var i = 0; i < pages.Count; i++)
        {
            pageObjectIds.Add(4 + i * 2);
            pageObjectIds.Add(5 + i * 2);
        }

        objects.Add(Latin1("<< /Type /Catalog /Pages 2 0 R >>"));
        objects.Add(Latin1($"<< /Type /Pages /Kids [{string.Join(' ', pageObjectIds.Where((_, index) => index % 2 == 0).Select(id => $"{id} 0 R"))}] /Count {pages.Count} >>"));
        objects.Add(Latin1("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));

        for (var i = 0; i < pages.Count; i++)
        {
            var contentId = 5 + i * 2;
            var content = Latin1(pages[i]);
            objects.Add(Latin1(
                $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {contentId} 0 R >>"));
            objects.Add(Concat(
                Latin1($"<< /Length {content.Length} >>\nstream\n"),
                content,
                Latin1("\nendstream")));
        }

        var output = new MemoryStream();
        var ascii = new StreamWriter(output, Encoding.ASCII, leaveOpen: true) { NewLine = "\n" };
        ascii.Write("%PDF-1.4\n");
        ascii.Flush();

        var offsets = new List<long> { 0 };
        for (var i = 0; i < objects.Count; i++)
        {
            offsets.Add(output.Position);
            ascii.Write($"{i + 1} 0 obj\n");
            ascii.Flush();
            output.Write(objects[i]);
            ascii.Write("\nendobj\n");
            ascii.Flush();
        }

        var xref = output.Position;
        ascii.Write($"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        for (var i = 1; i < offsets.Count; i++)
            ascii.Write($"{offsets[i]:D10} 00000 n \n");
        ascii.Write($"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        ascii.Flush();
        return output.ToArray();
    }

    private static byte[] Latin1(string text)
    {
        var bytes = new byte[text.Length];
        for (var i = 0; i < text.Length; i++)
            bytes[i] = text[i] <= 0xFF ? (byte)text[i] : (byte)'?';
        return bytes;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(p => p.Length)];
        var offset = 0;
        foreach (var part in parts)
        {
            Buffer.BlockCopy(part, 0, result, offset, part.Length);
            offset += part.Length;
        }

        return result;
    }

    private static string Escape(string text)
    {
        var builder = new StringBuilder(text.Length + 8);
        foreach (var c in text)
        {
            if (c == '\\' || c == '(' || c == ')')
                builder.Append('\\').Append(c);
            else if (c < 32 || c > 126)
                builder.Append('?');
            else
                builder.Append(c);
        }

        return builder.ToString();
    }
}
