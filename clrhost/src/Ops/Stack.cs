using System;
using System.Collections.Generic;
using System.Linq;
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
        var ended = new List<uint>();
        s.Attempt(() =>
        {
            ClrRuntime runtime = s.Runtime(args);
            using var finder = new CodeFinder(s, runtime);
            foreach (ClrThread thread in s.ThreadsOf(runtime))
            {
                if (s.IsStopped || rows.IsFull)
                    break;
                if (!thread.IsAlive || (wanted.Count != 0 && !wanted.Contains(thread.OSThreadId)))
                    continue;
                if (s.Reader.HasEnded(thread.OSThreadId))
                    ended.Add(thread.OSThreadId);
                else
                    s.AttemptOne(() => Walk(s, finder, thread, maxFrames, rows));
            }
        });
        return new { rows, ended_tids = ended };        // gone from Windows, but still in the runtime's list
    }

    private static void Walk(Session s, CodeFinder finder, ClrThread thread, int maxFrames, RowList rows)
    {
        long failures = s.Reader.Failures;
        ClrStackFrame[] frames = [];
        s.Reader.WithDecoy(s_decoy, () => frames = thread.EnumerateStackTrace(includeContext: false, maxFrames).ToArray());
        if (frames.Length == 1 && IsLeftOver(s, finder, frames[0]))
            return;                 // the thread is in native code only

        var found = new List<Row>();
        ClrStackFrame? inner = null;
        foreach (ClrStackFrame frame in frames)
        {
            bool isManaged = frame.Kind == ClrStackFrameKind.ManagedMethod;
            ulong at = IsCallSite(inner) ? frame.InstructionPointer - 1 : frame.InstructionPointer;
            // Not frame.Method: when the code of a method ends with a call, the address behind it is that of the next one.
            ClrMethod? method = isManaged ? finder.Find(at).Method : frame.Method;
            if (isManaged && method is null)
                s.Reader.MissUnlessExplained(failures);         // it is managed code, so there is a method
            found.Add(Describe(s, thread, frame, method, found.Count, at));
            inner = frame;
        }
        // ClrMD names the frames after the walk: if it was stopped, they may all be there, but wrong.
        if (!s.IsStopped)
            found.TrueForAll(rows.Add);
    }

    /// <summary>
    /// For a thread without managed frames, ClrMD 4.2 gives one frame all the same: the debugging DLL says that
    /// there is none, and ClrMD takes for it what is in a buffer that it has borrowed from a shared pool. That
    /// was a frame of the thread before, or the registers of this one. So those buffers get an address that
    /// cannot be (see <see cref="TargetReader.WithDecoy"/>); should ClrMD find another buffer all the same,
    /// then the "managed" frame is in code that the runtime does not know.
    /// </summary>
    private static bool IsLeftOver(Session s, CodeFinder finder, ClrStackFrame frame)
    {
        if (frame.Kind != ClrStackFrameKind.ManagedMethod || frame.Method is not null)
            return false;
        if (!s.Reader.CanExist(frame.InstructionPointer))
            return true;
        bool isUnknown = false;
        s.Reader.Trial(() =>
        {
            isUnknown = finder.Find(frame.InstructionPointer) is { Kind: CodeKind.None } or { Kind: CodeKind.Helper, Helper: null };
            return false;
        });
        return !s.IsStopped && isUnknown;
    }

    /// <param name="at">In the statement that the frame is at.</param>
    private static Row Describe(Session s, ClrThread thread, ClrStackFrame frame, ClrMethod? method, int index, ulong at)
    {
        bool managed = frame.Kind == ClrStackFrameKind.ManagedMethod;
        return new Row()
            .Set("tid", thread.OSThreadId)
            .Set("managed_id", thread.ManagedThreadId)
            .Set("frame", index)
            .Set("kind", managed ? "managed" : "runtime")
            .Text("method", managed ? NameOf(s, method) : NameOf(s, frame))
            .Text("module", s.NameOf(method?.Type.Module))
            .Address("ip", frame.InstructionPointer)
            .Address("sp", frame.StackPointer)
            .Set("il_offset", managed && method is not null ? Methods.ILOffset(method, at) : null);
    }

    /// <summary>"Type.Method(Parameters)", or without the parentheses when the parameters cannot be read.</summary>
    private static string? NameOf(Session s, ClrMethod? method)
    {
        if (method is null)
            return null;
        (string? whole, string? name) = s.SignatureOf(method);
        return whole ?? name;
    }

    /// <summary>A frame of the runtime itself, and the method that it stands for: "[GCFrame] (Type.Method)".</summary>
    private static string NameOf(Session s, ClrStackFrame frame)
    {
        string name = $"[{frame.FrameName}]";
        return frame.Method is not null && Methods.NameOf(s, frame.Method) is string method && s.NameOf(frame.Method.Type) is string type
            ? $"{name} ({type}.{method})" : name;
    }

    /// <summary>
    /// Whether a frame's address is the one after a call, which may belong to the next statement already.
    /// It is not in the innermost frame, nor where the thread was interrupted.
    /// </summary>
    private static bool IsCallSite(ClrStackFrame? inner) => inner is not null
        && !(inner.Kind == ClrStackFrameKind.Runtime
             && inner.FrameName is "FaultingExceptionFrame" or "ResumableFrame" or "RedirectedThreadFrame");
}
