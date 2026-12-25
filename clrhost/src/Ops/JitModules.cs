using System;
using System.Text;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>What tells one loaded module from another that came to the same place later.</summary>
internal static class JitModules
{
    private const uint Signature = 0x424A5342;          // "BSJB"

    /// <summary>
    /// The identity that the compiler gave to a module; null when it cannot be read. It is taken from the raw
    /// metadata (ECMA-335, II.24): only a few bytes of it are needed, and it may be many megabytes.
    /// </summary>
    public static string? Mvid(TargetReader reader, ClrModule module)
    {
        ulong start = module.MetadataAddress;
        ulong size = module.MetadataLength;
        if (start == 0 || size is < 32 or > int.MaxValue || !reader.Read(start, out uint signature) || signature != Signature
            || !reader.Read(start + 12, out uint version) || version > 256)
            return null;
        ulong at = start + 16 + version;
        if (!reader.Read(at + 2, out ushort streams))
            return null;
        at += 4;
        ulong tables = 0, guids = 0;
        Span<byte> name = stackalloc byte[32];
        for (int i = 0; i < Math.Min(streams, (ushort)16); i++)
        {
            if (!reader.Read(at, out uint offset) || reader.Read(at + 8, name) < 8)
                return null;
            int length = name.IndexOf((byte)0);
            if (length < 0)
                return null;
            string text = Encoding.ASCII.GetString(name[..length]);
            if (text is "#~" or "#-")
                tables = start + offset;
            else if (text == "#GUID")
                guids = start + offset;
            at += 8 + (uint)((length + 4) & ~3);
        }
        // The first table is that of the module itself, with one row: generation, name, and then this identity.
        if (tables == 0 || guids == 0 || !reader.Read(tables + 6, out byte wide) || !reader.Read(tables + 8, out ulong present) || (present & 1) == 0)
            return null;
        ulong rows = tables + 24 + 4 * (uint)System.Numerics.BitOperations.PopCount(present);
        ulong field = rows + 2 + ((wide & 1) != 0 ? 4u : 2u);
        uint index;
        if ((wide & 2) != 0 ? !reader.Read(field, out index) : !ReadShort(reader, field, out index))
            return null;
        return index is > 0 and < 0x1000 && reader.Read(guids + (index - 1) * 16, out Guid mvid) ? mvid.ToString() : null;
    }

    private static bool ReadShort(TargetReader reader, ulong address, out uint value)
    {
        bool ok = reader.Read(address, out ushort half);
        value = half;
        return ok;
    }
}
