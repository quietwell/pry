using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// All machine code of a runtime: which methods are compiled, where each piece of their code is, how it was made.
/// <para>
/// Args: <c>ngen</c>, parts of the names of modules whose NGEN image is listed as well; "*" for all. There are
/// tens of thousands of methods in one, used or not, so without it they are left out and only counted.
/// </para>
/// <para>
/// The answer has <c>modules</c> as rows, and the methods in <c>packed</c>, see <see cref="JitTable"/>.
/// <c>complete</c> says whether every module is there, and every piece of code with the method it belongs to. That can
/// be true although there are holes: then only names or tiers are missing, and are null.
/// </para>
/// </summary>
internal sealed class JitMap : IOp
{
    public string Name => "jit_map";

    public object Run(Session s, JsonElement args)
    {
        string[] ngen = Args.List(args, "ngen").Select(n => n.ValueKind == JsonValueKind.String ? n.GetString()!
            : throw new OpException("bad_arg", "'ngen' has to be a list of names")).ToArray();
        var modules = new RowList(s.Reader);
        var table = new JitTable(s);
        JitWalk? walk = null;
        bool isComplete = false;
        s.Attempt(() =>
        {
            ClrRuntime runtime = s.Runtime(args);
            ClrModule[] listed = runtime.EnumerateModules().ToArray();
            s.CheckCount(listed.Length, TargetReader.Limits.MaxModules);
            bool listIsWhole = s.Reader.Failures == 0;
            ClrModule[] loaded = listed.Where(m => m.Address != 0).ToArray();
            if (loaded.Length != listed.Length)
                s.Reader.MissUnlessExplained(0);    // one is there of which not even the place could be read
            HashSet<ClrModule> known = loaded.Where(m => IsKnown(s, m, listIsWhole)).ToHashSet();
            using var dac = new JitDac(runtime);
            walk = new JitWalk(s, runtime, dac);
            walk.Prefetch(loaded);
            isComplete = Walk(s, walk, table, loaded, ngen) && s.Holes == 0;
            isComplete &= table.Identify(dac);
            // a method belongs to a module: without these rows no name says which
            foreach (ClrModule module in loaded)
            {
                isComplete &= s.AttemptOne(() => modules.Add(Describe(s, module, known.Contains(module) ? walk : null))) && !s.IsStopped;
                if (s.IsStopped)
                    break;
            }
            table.GiveNames(runtime);
        });
        string packed = table.Pack(out int leftOut);
        return new { modules, packed, methods = table.Methods, bodies = table.Bodies, left_out = leftOut, complete = isComplete && leftOut == 0 };
    }

    /// <summary>Collects all the code; false when something ended it early.</summary>
    private static bool Walk(Session s, JitWalk walk, JitTable table, ClrModule[] loaded, string[] ngen)
    {
        foreach (JitCode code in walk.Jitted())
        {
            if (!table.Add(code, JitKind.Jitted, null))
                return false;
        }
        bool isWhole = !s.IsStopped;
        foreach (ClrModule module in loaded)
        {
            if (s.IsStopped)
                return false;
            string name = module.Name is string path ? RuntimeNames.Leaf(path) : "";
            bool isWanted = ngen.Any(n => n == "*" || name.Contains(n, StringComparison.OrdinalIgnoreCase));
            isWhole &= s.AttemptOne(() =>
            {
                foreach (JitCode code in walk.Precompiled(module, isWanted))
                {
                    if (!table.Add(code, walk.ImageOf(module) == JitImage.Ngen ? JitKind.Ngen : JitKind.ReadyToRun, module))
                        isWhole = false;
                }
            });
            isWhole &= walk.ImageOf(module) != JitImage.Composite;      // its code is in an image that is not looked at
        }
        return isWhole && !s.IsStopped;
    }

    /// <summary>
    /// Whether everything was there when ClrMD asked for the facts about a module, which it does once: what it
    /// cannot get it replaces by something else, and does not say so.
    /// </summary>
    /// <param name="listIsWhole">Whether nothing was missing when the list was read. If something was, only a module
    /// counts of which there is everything that a file on disk has.</param>
    private static bool IsKnown(Session s, ClrModule module, bool listIsWhole)
    {
        long failures = s.Reader.Failures;
        return s.AttemptOne(() => _ = module.ImageBase != 0 ? module.Size : 0) && s.Reader.Failures == failures && !s.IsStopped
            && (listIsWhole || (module.AssemblyAddress != 0 && module.MetadataAddress != 0 && Path.IsPathFullyQualified(module.Name ?? "")
                                && (module.Layout != ModuleLayout.Unknown || module.AppDomain.Runtime.ClrInfo.Flavor != ClrFlavor.Core)));
    }

    /// <param name="walk">Null when the facts about the module are not known.</param>
    private static Row Describe(Session s, ClrModule module, JitWalk? walk) => walk is null ? new Row().Address("id", module.Address) : new Row()
        .Address("id", module.Address)
        .Text("name", module.Name is string name ? RuntimeNames.Leaf(name) : null)
        .Address("base", module.ImageBase)
        .Set("size", module.ImageBase != 0 && module.Size is > 0 and <= uint.MaxValue ? module.Size : null)
        .Address("assembly", module.AssemblyAddress)
        .Address("metadata", module.MetadataAddress)
        .Set("mvid", JitModules.Mvid(s.Reader, module))
        .Set("image", walk.ImageOf(module) switch
        {
            JitImage.ReadyToRun => "r2r",
            JitImage.Ngen => "ngen",
            JitImage.Composite => "composite",
            _ => null,
        });
}
