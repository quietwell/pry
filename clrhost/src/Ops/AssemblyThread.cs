using System;
using System.Threading;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Runs code that follows nested structures by recursion, on a stack that is large enough for the deepest ones of real
/// programs. Those of a hostile program can be nested in themselves, so the stack is watched, see <see cref="StackWatch"/>.
/// </summary>
internal static class DeepThread
{
    public const int NestedTooDeep = StackWatch.NestedTooDeep;

    private static readonly int s_limit = StackWatch.Reserve / 4;

    /// <summary>
    /// Waits until <paramref name="work"/>, which must not throw, is done. Calls <paramref name="watch"/> again and again meanwhile.
    /// </summary>
    public static void Run(string name, Action work, Action watch)
    {
        nint low = 0;
        using ManualResetEvent done = new(false), looked = new(false);
        var thread = new Thread(() =>
        {
            Volatile.Write(ref low, StackWatch.LowEnd());
            work();
            done.Set();
            looked.WaitOne();       // the stack is gone with the thread, and it must not be looked at then
        }, StackWatch.Reserve) { IsBackground = true, Name = name };
        thread.Start();
        while (!done.WaitOne(StackWatch.WatchMs))
        {
            watch();
            if (Volatile.Read(ref low) is var end and not 0)
                StackWatch.Check(end, name, s_limit);
        }
        looked.Set();
        thread.Join();
    }
}
