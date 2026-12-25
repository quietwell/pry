using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Runs code that follows nested structures by recursion, on a stack that is large enough for the deepest ones of real
/// programs.
/// <para>
/// Those of a hostile program can be nested in themselves. A stack that overflows ends a .NET process, but not always
/// at once: where Windows Error Reporting is switched off, the process was seen to stay without end. So the stack is
/// watched, and this process ends itself while there is still room.
/// </para>
/// </summary>
internal static unsafe class DeepThread
{
    /// <summary>
    /// The exit code when the stack was used up: that of Windows for the same (STATUS_STACK_OVERFLOW). pry takes a small
    /// code for one from outside, after which the same call may work. The reason is written to stderr.
    /// </summary>
    public const int NestedTooDeep = unchecked((int)0xC00000FD);

    private const int WatchMs = 10;
    private const uint Reserved = 0x2000;               // MEM_RESERVE

    // Only address space; memory is taken as far as it gets. The rest above the limit is for what may be used up from
    // one look to the next.
    private static readonly int s_stack = Environment.Is64BitProcess ? 512 << 20 : 64 << 20;
    private static readonly int s_limit = s_stack / 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryInformation
    {
        public nint BaseAddress, AllocationBase;
        public uint AllocationProtect;
        public nuint RegionSize;
        public uint State, Protect, Type;
    }

    [DllImport("kernel32")]
    private static extern void GetCurrentThreadStackLimits(out nint low, out nint high);

    [DllImport("kernel32")]
    private static extern nuint VirtualQuery(nint address, out MemoryInformation information, nuint size);

    [DllImport("kernel32")]
    private static extern bool TerminateProcess(nint process, uint exitCode);

    /// <summary>
    /// Waits until <paramref name="work"/>, which must not throw, is done. Calls <paramref name="watch"/> again and again meanwhile.
    /// </summary>
    public static void Run(string name, Action work, Action watch)
    {
        nint low = 0;
        using ManualResetEvent done = new(false), looked = new(false);
        var thread = new Thread(() =>
        {
            GetCurrentThreadStackLimits(out nint start, out _);
            Volatile.Write(ref low, start);
            work();
            done.Set();
            looked.WaitOne();       // the stack is gone with the thread, and it must not be looked at then
        }, s_stack) { IsBackground = true, Name = name };
        thread.Start();
        while (!done.WaitOne(WatchMs))
        {
            watch();
            if (Volatile.Read(ref low) is var end and not 0 && Unused(end) < (nuint)(s_stack - s_limit))
            {
                Log.Write($"the {name} went {s_limit >> 20} MB deep into something that is nested in itself, or nearly without end");
                TerminateProcess(-1, unchecked((uint)NestedTooDeep));
            }
        }
        looked.Set();
        thread.Join();
    }

    /// <summary>The part of a stack that was never touched. It lies at the low end and is reserved, but no memory yet.</summary>
    private static nuint Unused(nint low) =>
        VirtualQuery(low, out MemoryInformation at, (nuint)sizeof(MemoryInformation)) == 0 ? nuint.MaxValue
        : at.State == Reserved ? at.RegionSize : 0;
}
