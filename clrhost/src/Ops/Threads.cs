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

    private static Row Describe(Session s, ClrThread thread)
    {
        ClrException? exception = thread.CurrentException;
        return new Row()
            .Set("tid", thread.OSThreadId)
            .Set("managed_id", thread.ManagedThreadId)
            .Set("alive", thread.IsAlive)
            .Set("finalizer", thread.IsFinalizer)
            .Set("gc_thread", thread.IsGc)
            .Set("lock_count", thread.LockCount == uint.MaxValue ? null : thread.LockCount)     // not told by .NET 10
            .Set("exception", exception is null ? null
                : new Row().Text("type", s.NameOf(exception.Type)).Text("message", exception.Message));
    }
}
