using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The threads that a runtime knows, also those that have ended but are not forgotten yet.</summary>
internal sealed class Threads : IOp
{
    public string Name => "threads";

    public object Run(Session s, JsonElement args)
    {
        var rows = new RowList(s.Reader);
        s.Attempt(() =>
        {
            foreach (ClrThread thread in s.ThreadsOf(s.Runtime(args)))
            {
                if (s.IsStopped || rows.IsFull)
                    break;
                s.AttemptOne(() =>
                {
                    Row row = Describe(s, thread);
                    if (!s.IsStopped)
                        rows.Add(row);
                });
            }
        });
        return new { rows };
    }

    /// <summary>
    /// The text of an exception: empty when it was thrown without one, null when it cannot be read. ClrMD says
    /// null for both. .NET shows a text of its own for an exception without one.
    /// </summary>
    private static string? MessageOf(Session s, ClrException exception)
    {
        long failures = s.Reader.Failures;
        if (exception.Message is string message)
            return message;
        if (s.Reader.Failures == failures && exception.Type.GetFieldByName("_message") is ClrInstanceField field
            && s.Reader.ReadPointer(field.GetAddress(exception.Address), out ulong text) && text == 0)
            return "";
        s.Reader.MissUnlessExplained(failures);
        return null;
    }

    private static Row Describe(Session s, ClrThread thread)
    {
        ClrException? exception = thread.CurrentException;
        bool hasEnded = s.Reader.HasEnded(thread.OSThreadId);
        Row row = new Row()
            .Set("tid", thread.OSThreadId)
            .Set("managed_id", thread.ManagedThreadId)
            .Set("alive", thread.IsAlive && !hasEnded)
            .Set("finalizer", thread.IsFinalizer)
            .Set("gc_thread", thread.IsGc)
            .Set("lock_count", thread.LockCount == uint.MaxValue ? null : thread.LockCount)     // not told by .NET 10
            .Set("exception", exception is null ? null
                : new Row().Text("type", s.NameOf(exception.Type)).Text("message", MessageOf(s, exception)));
        return hasEnded ? row.Set("kind", "ended") : row;       // the runtime has not noticed
    }
}
