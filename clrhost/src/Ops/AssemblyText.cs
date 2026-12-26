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
    /// <summary>The most characters of a text. No artifact is larger than what pry can hold in memory at once.</summary>
    public const int MaxChars = 32 << 20;

    private readonly StringBuilder _text = new();
    private readonly int _most;

    public AssemblyText(int most = MaxChars) : base(System.Globalization.CultureInfo.InvariantCulture)
    {
        CoreNewLine = ['\n'];
        _most = most;
    }

    /// <summary>Whether the text goes on behind the limit.</summary>
    public bool IsFull { get; private set; }

    public override Encoding Encoding => Encoding.Unicode;

    public override void Write(char value)
    {
        if (value != '\r')
            Add([value]);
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

    /// <summary>Takes as much as there is room for, and ends the visit of the syntax tree when that is not all.</summary>
    private void Add(ReadOnlySpan<char> part)
    {
        int room = _most - _text.Length;
        if (part.Length <= room)
        {
            _text.Append(part);
            return;
        }
        _text.Append(part[..Characters.Whole(part, room)]);
        IsFull = true;
        throw new FullException();
    }

    public sealed class FullException : Exception;
}

/// <summary>Pieces of a text that do not end between the two halves of a character.</summary>
internal static class Characters
{
    /// <summary><paramref name="count"/>, or one less when only half of the last character would be in it.</summary>
    public static int Whole(ReadOnlySpan<char> text, int count) =>
        count > 0 && count < text.Length && char.IsHighSurrogate(text[count - 1]) ? count - 1 : count;

    /// <summary>How many characters at the start of a text take at most so many bytes when <see cref="Json"/> writes them.</summary>
    public static int Fitting(ReadOnlySpan<char> text, int bytes)
    {
        int count = 0;
        for (; count < text.Length; count++)
        {
            bytes -= text[count] switch { '"' or '\\' or '\n' or '\t' => 2, >= ' ' and <= '~' => 1, _ => 6 };
            if (bytes < 0)
                break;
        }
        return Whole(text, count);
    }
}

/// <summary>
/// Some lines of a text, and where they are in it. <paramref name="LineChars"/> is how long the line is that was cut.
/// </summary>
internal sealed record Excerpt(int Start, int Length, int FirstLine, int Lines, int AllLines, int? LineChars = null)
{
    public bool IsLineCut => LineChars is not null;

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
        int? lineChars = null;
        while (count < lines && stop < text.Length)
        {
            int next = text.IndexOf('\n', stop) is var end and >= 0 ? end + 1 : text.Length;
            if (next - start > chars)
            {
                if (count != 0)
                    break;
                lineChars = text.AsSpan(start, next - start).TrimEnd('\n').Length;
                next = start + Characters.Whole(text.AsSpan(start), chars);
            }
            stop = next;
            count++;
            if (lineChars is not null)
                break;
        }
        return new Excerpt(start, stop - start, first, count, all, lineChars);
    }
}
