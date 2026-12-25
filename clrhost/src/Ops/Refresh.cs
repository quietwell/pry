using System.Text.Json;

namespace Pry.ClrHost.Ops;

/// <summary>Has the next call see the process as it is then. Comes before every other call on a process.</summary>
internal sealed class Refresh : IOp
{
    public string Name => "refresh";

    public object Run(Session s, JsonElement args)
    {
        s.Refresh(args);
        return new { };
    }
}
