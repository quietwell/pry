using System;
using System.Diagnostics;

namespace Pry.ClrHost;

/// <summary>Notes for people, on stderr. pry shows the end of them when the helper fails.</summary>
internal static class Log
{
    private const int MaxLength = 2000;

    public static void Write(string text) =>
        Console.Error.WriteLine(text.Length > MaxLength ? text[..MaxLength] : text);

    /// <summary>Notes an error with the place where it happened. Its message may repeat a text of the target.</summary>
    public static void Write(string what, Exception e)
    {
        e = e.GetBaseException();
        Write($"{what}: {e.GetType().Name}: {Text.Quote(e.Message)}\n{e.StackTrace}");
    }

    /// <summary>
    /// Listens to what ClrMD traces. The reason why it refused a signature is told nowhere else.
    /// </summary>
    internal sealed class Tracing : TraceListener
    {
        public string Last { get; private set; } = "";

        public override void Write(string? message)
        {
            // only a prefix that says "error"; the text follows in WriteLine
        }

        public override void WriteLine(string? message) => Last = message ?? "";
    }
}
