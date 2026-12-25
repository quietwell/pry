using System;
using System.IO;
using System.Text;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Takes the text that the decompiler writes, up to a limit. Every line ends with a line feed only; the decompiler ends
/// some comments with a carriage return as well, and writes one that belongs to the text as an escape sequence.
/// </summary>
internal sealed class AssemblyText : TextWriter
{
    private const int MaxChars = 32 << 20;

    private readonly StringBuilder _text = new();

    public AssemblyText() : base(System.Globalization.CultureInfo.InvariantCulture) => CoreNewLine = ['\n'];

    /// <summary>Whether the text goes on behind the limit.</summary>
    public bool IsFull { get; private set; }

    public override Encoding Encoding => Encoding.Unicode;

    public override void Write(char value)
    {
        if (value == '\r')
            return;
        Reserve(1);
        _text.Append(value);
    }

    public override void Write(string? value)
    {
        if (value is not null)
            Write(value.AsSpan());
    }

    public override void Write(char[] buffer, int index, int count) => Write(buffer.AsSpan(index, count));

    public override void Write(ReadOnlySpan<char> buffer)
    {
        while (buffer.IndexOf('\r') is var end and >= 0)
        {
            Add(buffer[..end]);
            buffer = buffer[(end + 1)..];
        }
        Add(buffer);
    }

    public override string ToString() => _text.ToString();

    private void Add(ReadOnlySpan<char> part)
    {
        Reserve(part.Length);
        _text.Append(part);
    }

    /// <summary>Ends the visit of the syntax tree when there is no more room.</summary>
    private void Reserve(int count)
    {
        if (count <= MaxChars - _text.Length)
            return;
        IsFull = true;
        throw new FullException();
    }

    public sealed class FullException : Exception;
}

/// <summary>Some lines of a text.</summary>
internal sealed record Excerpt(string Text, int FirstLine, int Lines, int AllLines, bool IsLineCut)
{
    /// <summary>
    /// At most this many lines and characters from a line on, counted from 0. A line that does not fit goes to the next
    /// excerpt; only one that is too long for any is cut.
    /// </summary>
    public static Excerpt Of(string text, int first, int lines, int chars)
    {
        int all = text.AsSpan().TrimEnd('\n').Count('\n') + (text.Length == 0 ? 0 : 1);
        int start = 0;
        for (int i = 0; i < first && start < text.Length; i++)
            start = text.IndexOf('\n', start) is var end and >= 0 ? end + 1 : text.Length;

        int stop = start, count = 0;
        bool isCut = false;
        while (count < lines && stop < text.Length)
        {
            int next = text.IndexOf('\n', stop) is var end and >= 0 ? end + 1 : text.Length;
            if (next - start > chars)
            {
                if (count != 0)
                    break;
                isCut = true;
                next = start + chars - (char.IsHighSurrogate(text[start + chars - 1]) ? 1 : 0);
            }
            stop = next;
            count++;
            if (isCut)
                break;
        }
        return new Excerpt(text[start..stop], first, count, all, isCut);
    }
}
