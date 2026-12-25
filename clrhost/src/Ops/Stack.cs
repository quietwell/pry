using System;
using System.Buffers;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The managed frames of threads, innermost first.</summary>
internal sealed class Stack : IOp
{
    private const int MaxFrames = 1024, UsualFrames = 64;

    private static readonly ulong s_decoy = nuint.MaxValue;

    public string Name => "stack";

    public object Run(Session s, JsonElement args)
    {
        HashSet<uint> wanted = Args.List(args, "tids").Select(t => (uint)Args.Address(t, "tids")).ToHashSet();
        int maxFrames = Math.Clamp(Args.Number(args, "max_frames", UsualFrames), 1, MaxFrames);
        var rows = new RowList(s.Reader);
        s.Attempt(() =>
        {
            foreach (ClrThread thread in s.ThreadsOf(s.Runtime(args)))
            {
                if (s.IsStopped || rows.IsFull)
                    break;
                if (thread.IsAlive && (wanted.Count == 0 || wanted.Contains(thread.OSThreadId)))
                    s.AttemptOne(() => Walk(s, thread, maxFrames, rows));
            }
        });
        return new { rows };
    }

    private static void Walk(Session s, ClrThread thread, int maxFrames, RowList rows)
    {
        ClrStackFrame[] frames = [];
        PlaceDecoy();
        s.Reader.WithDecoy(s_decoy, () => frames = thread.EnumerateStackTrace(includeContext: false, maxFrames).ToArray());
        if (frames.Length == 1 && frames[0].InstructionPointer == s_decoy)
            return;                 // the thread is in native code only

        var found = new List<Row>();
        ClrStackFrame? inner = null;
        foreach (ClrStackFrame frame in frames)
        {
            found.Add(Describe(s, thread, frame, found.Count, IsCallSite(inner)));
            inner = frame;
        }
        // ClrMD names the frames after the walk: if it was stopped, they may all be there, but wrong.
        if (!s.IsStopped)
            found.TrueForAll(rows.Add);
    }

    /// <summary>
    /// For a thread without managed frames, ClrMD 4.2 gives one frame all the same. Its address is what an
    /// earlier user left in a buffer from the shared pool: often a frame of the thread before. So the next
    /// buffer that this thread gets from the pool is filled with an address that cannot be.
    /// </summary>
    private static void PlaceDecoy()
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(Contexts.SizeOf(RuntimeInformation.ProcessArchitecture));
        Array.Fill(buffer, byte.MaxValue);     // gives s_decoy, where nothing can be
        ArrayPool<byte>.Shared.Return(buffer);
    }

    private static Row Describe(Session s, ClrThread thread, ClrStackFrame frame, int index, bool isCallSite)
    {
        bool managed = frame.Kind == ClrStackFrameKind.ManagedMethod;
        string? signature = managed && frame.Method is not null ? Methods.SignatureOf(s, frame.Method) : null;
        if (managed && frame.Method is null)
            s.Reader.Miss();        // it is managed code, so there is a method
        ulong at = isCallSite ? frame.InstructionPointer - 1 : frame.InstructionPointer;
        return new Row()
            .Set("tid", thread.OSThreadId)
            .Set("managed_id", thread.ManagedThreadId)
            .Set("frame", index)
            .Set("kind", managed ? "managed" : "runtime")
            .Text("method", managed ? signature : NameOf(s, frame))
            .Text("module", frame.Method is null ? null : Methods.ModuleOf(frame.Method))
            .Address("ip", frame.InstructionPointer)
            .Address("sp", frame.StackPointer)
            .Set("il_offset", managed && frame.Method is not null ? Methods.ILOffset(frame.Method, at) : null);
    }

    /// <summary>A frame of the runtime itself, and the method that it stands for: "[GCFrame] (Type.Method)".</summary>
    private static string NameOf(Session s, ClrStackFrame frame)
    {
        string name = $"[{frame.FrameName}]";
        return frame.Method is not null && Methods.SignatureOf(s, frame.Method) is not null && s.NameOf(frame.Method.Type) is string type
            ? $"{name} ({type}.{frame.Method.Name})" : name;
    }

    /// <summary>
    /// Whether a frame's address is the one after a call, which may belong to the next statement already.
    /// It is not in the innermost frame, nor where the thread was interrupted.
    /// </summary>
    private static bool IsCallSite(ClrStackFrame? inner) => inner is not null
        && !(inner.Kind == ClrStackFrameKind.Runtime
             && inner.FrameName is "FaultingExceptionFrame" or "ResumableFrame" or "RedirectedThreadFrame");
}
