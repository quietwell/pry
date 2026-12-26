using System;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Where the table of functions of a ReadyToRun image starts, and with it each search of the debugging DLL.
/// <para>
/// Asked about a method that was never used, the DLL goes back through the table to the nearest one that was. It does not stop at the
/// start, but takes what lies before it for entries. That ends where the memory ends, if nothing happens before; but one of these
/// can by chance begin where a method in use does, and then the DLL follows the rest of it to anywhere. In the plain WinForms program of
/// .NET 10 this is so. Such a refused read says nothing about the target, so the search is stopped where it leaves the table.
/// </para>
/// </summary>
/// <param name="Before">Where the entry before the first one would be.</param>
/// <param name="Entry">The size of an entry.</param>
internal readonly record struct TableStart(ulong Before, uint Entry)
{
    private const uint ReadyToRun = 0x00525452, MaxSections = 1000;      // "RTR\0"
    private const int RuntimeFunctions = 102;

    /// <summary>
    /// The start as the headers of the image say, if the runtime agrees; otherwise null. The program can overwrite the headers, but the DLL
    /// goes by what the runtime noted when it loaded the image: asked about the byte before the first function, it finds nothing at
    /// once. If the table went on there, it would look at the entry before. Nothing that is missing here counts.
    /// </summary>
    /// <param name="reader">The target.</param>
    /// <param name="dac">The debugging DLL.</param>
    /// <param name="image">Where the image is.</param>
    /// <param name="header">Where its header of the precompiled code is.</param>
    public static TableStart? Of(TargetReader reader, JitDac dac, ulong image, ulong header)
    {
        TableStart? found = null;
        reader.Trial(() =>
        {
            if (PlaceOf(reader, header) is not (uint table, uint size) || !reader.Read(image + table, out uint first) || first == 0)
                return false;
            uint entry = EntryOf(reader);
            if (size < entry)
                return false;
            var start = new TableStart(image + table - entry, entry);
            long failures = reader.Failures;
            bool isCode = start.TryGetCode(reader, dac, image + first - 1, out _, out bool isAtStart);
            if (!isCode && !isAtStart && reader.Failures == failures && reader.Stop == StopReason.None)
                found = start;
            return false;
        });
        return found;
    }

    /// <summary>Where the table is in the image and how long, as the headers say; null when they do not, or cannot be read.</summary>
    public static (uint Table, uint Size)? PlaceOf(TargetReader reader, ulong header)
    {
        if (!reader.Read(header, out uint signature) || signature != ReadyToRun || !reader.Read(header + 12, out uint sections))
            return null;
        for (uint i = 0; i < Math.Min(sections, MaxSections); i++)
        {
            ulong section = header + 16 + i * 12;
            if (!reader.Read(section, out int type))
                return null;
            if (type == RuntimeFunctions)
                return reader.Read(section + 4, out uint table) && reader.Read(section + 8, out uint size) ? (table, size) : null;
        }
        return null;
    }

    /// <summary>x64: start, end, unwind data; x86: start, unwind data.</summary>
    public static uint EntryOf(TargetReader reader) => reader.PointerSize == 8 ? 12u : 8u;

    /// <summary>The same as <see cref="JitDac.TryGetCode"/>, but the search ends at the start of the table.</summary>
    /// <param name="reader">The target.</param>
    /// <param name="dac">The debugging DLL.</param>
    /// <param name="address">The address.</param>
    /// <param name="code">The nearest method in use.</param>
    /// <param name="isAtStart">Whether it came to the start: then no method in use is at the address or before it.</param>
    public bool TryGetCode(TargetReader reader, JitDac dac, ulong address, out JitCode code, out bool isAtStart)
    {
        JitCode near = default;
        bool isCode = false;
        isAtStart = reader.WithFence(Before, Entry, () => isCode = dac.TryGetCode(address, out near));
        code = near;
        return isCode;
    }
}
