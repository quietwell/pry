using System;
using System.Buffers.Binary;
using System.Linq;

namespace Pry.ClrHost.Tests;

/// <summary>
/// What protectors do: they overwrite the headers of an image in the memory of its own program, so that nobody can save it. The runtime
/// has read them when it loaded the image, and goes on without them.
/// </summary>
internal static class Overwriting
{
    /// <summary>Changes the memory of a program as it would do itself.</summary>
    public static void Put(ProgramMemory memory, RunningProgram program, ulong at, params byte[] bytes)
    {
        for (uint i = 0; i < bytes.Length; i++)
        {
            ulong page = PageCache.PageOf(at + i);
            if (!memory.Changed.TryGetValue(page, out byte[]? changed))
                memory.Changed[page] = changed = (byte[])program.Page(page).Clone();
            changed[at + i - page] = bytes[i];
        }
    }

    public static uint Number(RunningProgram program, ulong at)
    {
        ulong page = PageCache.PageOf(at);
        return BinaryPrimitives.ReadUInt32LittleEndian(program.Page(page).AsSpan((int)(at - page), 4));
    }

    /// <summary>The parts of the headers of a ReadyToRun image that somebody could overwrite.</summary>
    public static (string Part, ulong At, int Size)[] PartsOf(RunningProgram program, ulong image)
    {
        ulong pe = image + Number(program, image + 0x3C), directories = pe + 24 + (Programs.X86 ? 96u : 112u);
        ulong cor = image + Number(program, directories + 14 * 8), header = image + Number(program, cor + 64);
        ulong EntryOf(uint table) => Enumerable.Range(0, (int)Number(program, header + 12)).Select(i => header + 16 + (uint)i * 12).Single(at => Number(program, at) == table);
        return
        [
            ("page", image, PageCache.PageSize), ("MZ", image, 2), ("place of PE", image + 0x3C, 4), ("PE", pe, 4), ("kind", pe + 24, 2),
            ("directories", directories, 128), ("sections", pe + 24 + (Programs.X86 ? 224u : 240u), 400),
            ("COR entry", directories + 14 * 8, 8), ("COR header", cor, 72), ("way to the code", cor + 64, 8), ("RTR", header, 4),
            ("number of tables", header + 12, 4), ("functions", EntryOf(102), 12), ("size of the functions", EntryOf(102) + 8, 4),
            ("methods", EntryOf(103), 12), ("size of the generic methods", EntryOf(109) + 8, 4), ("generic methods", EntryOf(109), 12),
        ];
    }
}
