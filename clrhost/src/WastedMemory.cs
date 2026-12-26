using System;
using System.Runtime.InteropServices;

namespace Pry.ClrHost;

/// <summary>
/// Notices when the debugging DLL takes memory for nothing, and says when that is enough.
/// <para>
/// To name a type, that of .NET Framework makes room for all of the metadata of its module, some megabytes, and copies it
/// there. If one page is missing it gives up, but keeps the room until the next flush, and does the same again for the
/// next name. With a few thousand types that took 39 GB, within seconds. It is no memory of .NET, so no limit of the
/// garbage collector applies, and the DLL cannot be stopped from outside; that all reads come through here is the only
/// way to notice. That of .NET 10 reads in the same way and gives the room back, so what counts is what is really gone.
/// </para>
/// </summary>
internal sealed class WastedMemory
{
    private const int Smallest = 0x10000;       // of a read that counts; a small one that fails costs nothing
    private const long Step = 64 << 20;         // that many bytes may be asked for in vain until somebody looks at the memory

    private long _before = -1, _looked;

    /// <summary>In bytes. The rest of the helper stays far below that. Only a test sets it.</summary>
    public long Most { get; set; } = Environment.Is64BitProcess ? 1L << 30 : 256L << 20;

    /// <summary>What was asked for in vain since the last flush.</summary>
    public long Bytes { get; private set; }

    /// <summary>How much memory this process has for itself. A test can say something else.</summary>
    public Func<long> Measure { get; init; } = OwnMemory;

    /// <summary>Takes note of a read. False when the call has to end.</summary>
    public bool Allows(int wanted, int got)
    {
        if (got >= wanted || wanted < Smallest)
            return true;
        if (_before < 0)
            _before = Measure();
        Bytes += wanted;
        if (Bytes - _looked < Step)
            return true;
        _looked = Bytes;
        return Measure() - _before <= Most;
    }

    /// <summary>After a flush the debugging DLL has given back everything.</summary>
    public void Forget() => (Bytes, _looked, _before) = (0, 0, -1);

    private static long OwnMemory()
    {
        var counters = new Counters { Size = (uint)Marshal.SizeOf<Counters>() };
        return K32GetProcessMemoryInfo(-1, ref counters, counters.Size) ? (long)counters.PrivateUsage : 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Counters
    {
        public uint Size, PageFaults;
        public nuint PeakWorkingSet, WorkingSet, PeakPagedPool, PagedPool, PeakNonPagedPool, NonPagedPool, PagefileUsage, PeakPagefileUsage, PrivateUsage;
    }

    [DllImport("kernel32")]
    private static extern bool K32GetProcessMemoryInfo(nint process, ref Counters counters, uint size);
}

/// <summary>A source of memory for the debugging DLL.</summary>
internal interface IWastesMemory
{
    WastedMemory Wasted { get; }
}
