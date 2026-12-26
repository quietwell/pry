using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace Pry.ClrHost.Ops;

/// <summary>Opens the target and finds its .NET runtimes and their debugging DLLs.</summary>
internal sealed class Open : IOp
{
    public string Name => "open";

    public object Run(Session s, JsonElement args)
    {
        if (s.IsOpen)
            throw new OpException("bad_arg", "this helper already has a target");
        JsonElement dac = args.ValueKind == JsonValueKind.Object && args.TryGetProperty("dac", out JsonElement given) ? given : default;
        var sources = new DacSources(
            Args.Text(dac, "path"),
            Args.Flag(dac, "allow_download"),
            Args.List(dac, "servers").Select(e => e.ToString()).ToArray(),
            Args.Text(dac, "cache_dir"));

        switch (Args.Text(args, "source"))
        {
            case "live":
                s.OpenLive(args, sources);
                break;
            case "dump":
                s.OpenDump(Args.Text(args, "path"), sources);
                break;
            default:
                throw new OpException("bad_arg", "'source' has to be \"live\" or \"dump\"");
        }

        var runtimes = new RowList(s.Reader);
        foreach ((RuntimeEntry entry, int index) in s.Runtimes.Select((r, i) => (r, i)))
            runtimes.Add(Describe(entry, index));
        return new { runtimes };
    }

    /// <summary>"started" is only there for one in which nothing is seen running: false when that is certain, otherwise null.</summary>
    private static Row Describe(RuntimeEntry entry, int index)
    {
        Row row = Facts(entry, index);
        return entry.Runtime is null || entry.HasStarted == true ? row : row.Set("started", entry.HasStarted);
    }

    private static Row Facts(RuntimeEntry entry, int index) => new Row()
        .Set("index", index)
        .Set("flavor", entry.Flavor)
        .Set("version", entry.Version)
        .Text("arch", entry.Arch)
        .Address("base", entry.Base)
        .Text("module", entry.Module)
        .Set("single_file", entry.SingleFile)
        .Set("status", entry.Status)
        .Text("reason", entry.Status == RuntimeEntry.Ready ? null : entry.Reason)
        .Set("dac", new Dictionary<string, string>
        {
            ["name"] = entry.Dac?.Name ?? entry.DacName,
            ["origin"] = entry.Dac?.Origin ?? "",
            ["sha256"] = entry.Dac?.Sha256 ?? "",
        });
}
