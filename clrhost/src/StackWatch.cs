using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace Pry.ClrHost;

/// <summary>
/// Watches the stack of the thread that made it, and ends this process before the stack is used up.
/// <para>
/// ClrMD and the debugging DLL follow some structures by recursion, such as a type to its base type. In a hostile or damaged
/// target they can form a circle. A stack that overflows ends a .NET process, but not always at once: where Windows
/// Error Reporting is switched off, the process was seen to stay without end, and pry waited for all of its time.
/// </para>
/// </summary>
internal sealed unsafe class StackWatch : IDisposable
{
    /// <summary>
    /// The exit code when the stack was used up: that of Windows for the same (STATUS_STACK_OVERFLOW). pry takes a small
    /// code for one from outside, after which the same call may work. The reason is written to stderr.
    /// </summary>
    public const int NestedTooDeep = unchecked((int)0xC00000FD);

    /// <summary>
    /// How much a watched thread reserves. That is only address space; memory is taken as far as it gets. All above the limit is
    /// for what may be used up from one look to the next.
    /// </summary>
    public static int Reserve { get; } = Environment.Is64BitProcess ? 512 << 20 : 64 << 20;

    public const int WatchMs = 10;

    private const uint Reserved = 0x2000;               // MEM_RESERVE

    private readonly ManualResetEvent _working = new(false);
    private readonly Thread _watcher;
    private volatile bool _hasEnded;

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

    /// <param name="name">What the thread does, for the message.</param>
    /// <param name="limit">How much of its stack it may use, in bytes. The thread has to have <see cref="Reserve"/>.</param>
    public StackWatch(string name, int limit)
    {
        nint low = LowEnd();
        _watcher = new Thread(() =>
        {
            while (_working.WaitOne() && !_hasEnded)
            {
                Check(low, name, limit);
                Thread.Sleep(WatchMs);
            }
        }) { IsBackground = true, Name = $"watches the {name}" };
        _watcher.Start();
    }

    /// <summary>Does something under the watch. Between two of them the watch sleeps.</summary>
    public T During<T>(Func<T> work)
    {
        _working.Set();
        try
        {
            return work();
        }
        finally
        {
            _working.Reset();
        }
    }

    /// <summary>Must come before the thread ends: its stack is gone then, and must not be looked at.</summary>
    public void Dispose()
    {
        _hasEnded = true;
        _working.Set();
        _watcher.Join();
        _working.Dispose();
    }

    /// <summary>The low end of the stack of this thread, where it will not get to.</summary>
    public static nint LowEnd()
    {
        GetCurrentThreadStackLimits(out nint low, out _);
        return low;
    }

    /// <summary>Ends this process if a thread has used more of its stack than it may.</summary>
    public static void Check(nint low, string name, int limit)
    {
        if (Unused(low) >= (nuint)(Reserve - limit))
            return;
        Log.Write($"the {name} went {limit >> 20} MB deep into something that is nested in itself, or nearly without end");
        TerminateProcess(-1, unchecked((uint)NestedTooDeep));
    }

    /// <summary>The part of a stack that was never touched. It lies at the low end and is reserved, but no memory yet.</summary>
    private static nuint Unused(nint low) =>
        VirtualQuery(low, out MemoryInformation at, (nuint)sizeof(MemoryInformation)) == 0 ? nuint.MaxValue
        : at.State == Reserved ? at.RegionSize : 0;
}
