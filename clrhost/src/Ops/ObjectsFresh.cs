using System;
using System.Reflection;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Whether a garbage collection is moving objects right now. ClrMD asks the debugging DLL for that a single time,
/// with the first look at the heap, and <see cref="ClrRuntime.FlushCachedData"/> leaves the answer as it is: a
/// session that began during a collection would never see a calm heap again, and one that began before it would
/// take a heap in the middle of being rearranged for a calm one.
/// </summary>
internal static class ObjectsFresh
{
    private const BindingFlags Hidden = BindingFlags.Instance | BindingFlags.NonPublic;

    /// <summary>
    /// Makes ClrMD ask again. It has no way to be told so, hence the look into it; its version is fixed, and with
    /// another one this has to fail and not to go on with an old answer.
    /// </summary>
    public static void ForgetHeap(ClrRuntime runtime)
    {
        object? services = typeof(ClrRuntime).GetField("_services", Hidden)?.GetValue(runtime);
        FieldInfo heap = services?.GetType().GetField("_heapHelper", Hidden)
            ?? throw new InvalidOperationException("this version of ClrMD keeps the state of the heap somewhere else");
        heap.SetValue(services, null);
    }
}
