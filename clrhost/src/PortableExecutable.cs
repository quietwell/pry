namespace Pry.ClrHost;

/// <summary>What the headers of a module in memory say.</summary>
internal static class PortableExecutable
{
    /// <summary>The header of the precompiled code; false when a module has only IL, or when that cannot be read.</summary>
    public static bool TryFindNativeHeader(TargetReader reader, ulong image, out ulong header)
    {
        header = 0;
        if (!reader.Read(image, out ushort mz) || mz != 0x5A4D || !reader.Read(image + 0x3C, out uint pe)
            || !reader.Read(image + pe + 24, out ushort magic))
            return false;
        uint directories = magic == 0x20B ? 112u : 96u;
        if (!reader.Read(image + pe + 24 + directories + 14 * 8, out uint com) || com == 0)
            return false;
        if (!reader.Read(image + com + 64, out uint native) || native == 0)
            return false;
        header = image + native;
        return true;
    }
}
