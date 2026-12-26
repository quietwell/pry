using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>Finds the one module that a call is about.</summary>
internal static class AssemblyModules
{
    private const int MaxNamed = 12;
    private const string BuiltAtRunTime = "came from Reflection.Emit: built at run time as structures of the runtime, without any file "
        + "or image that could be saved or decompiled";

    /// <summary>To be called within <see cref="Session.Attempt"/>, which knows what an error means after a stop.</summary>
    public static ClrModule Find(Session s, ClrRuntime runtime, JsonElement args)
    {
        string wanted = Args.Text(args, "module").Trim();
        if (wanted.Length == 0)
            throw new OpException("bad_arg", "'module' has to say which module", "action='modules' lists them");
        ClrModule[] all = List(s, runtime);
        if (wanted.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            ulong address = Args.Address(JsonSerializer.SerializeToElement(wanted), "module");
            if (all.FirstOrDefault(m => address != 0 && m.ImageBase == address) is ClrModule there)
                return there;
        }
        // What an assembly calls itself counts as much as what its module is called. Reading that is a try: what is
        // missing for one module is no gap in an answer about another one.
        var assemblies = new Dictionary<ClrModule, string>();
        bool isUntold = false;
        bool isWhole = s.PlacesOf(runtime).IsWhole;             // first: who comes later does not see what is missing in the list
        s.Reader.Trial(() =>
        {
            foreach (ClrModule[] some in all.Chunk(AssemblyNames.AtOnce))
            {
                foreach ((ClrModule module, OwnName own) in some.Zip(AssemblyNames.Read(s, some)))
                {
                    isUntold |= !own.IsTold;
                    if (own.Name is not null)
                        assemblies[module] = own.Name;
                }
            }
            return false;
        });
        ClrModule[] found = all.Where(m => IsCalled(m, assemblies.GetValueOrDefault(m), wanted)).ToArray();
        if (s.IsStopped)
            throw new InvalidOperationException("reading was stopped before all modules had a name");      // so there is no telling
        if (found.Length == 1)
            return found[0];
        if (found.Length != 0)
        {
            ClrModule[] named = found.Take(MaxNamed).ToArray();
            string more = found.Length > MaxNamed ? ", ..." : "";
            // What tells them from each other comes last: a long hint may be cut.
            string others = !named.Any(m => assemblies.TryGetValue(m, out string? own) && IsOtherName(m, own)) ? ""
                : ". Module and assembly, in this order: " + string.Join(", ", named.Select(m =>
                    $"{Text.Quote(FileOf(m))} {Text.Quote(assemblies.GetValueOrDefault(m))}"));
            throw new OpException("ambiguous_module", $"{found.Length} modules or assemblies are called {Text.Quote(wanted)}",
                "pass the base address of one as module=: " + string.Join(", ", named.Select(m =>
                    m.ImageBase == 0 ? "(one without, built at run time)" : Text.Hex(m.ImageBase))) + more + others);
        }
        int built = all.Count(m => m.IsDynamic && m.Name is null && s.IsUnloaded(m) == false);
        IEnumerable<string> names = all.Select(FileOf).OfType<string>()
            .Concat(assemblies.Where(a => IsOtherName(a.Key, a.Value)).Select(a => a.Value));
        string[] near = Near.To(wanted, names.Distinct(), MaxNamed, Path.GetFileNameWithoutExtension);
        string similar = near.Length != 0 ? "similar names: " + string.Join(", ", near.Select(Text.Quote)) : "action='modules' lists them";
        if (s.Reader.Incomplete || !isWhole)
        {
            throw new OpException("read_failed", $"no module {Text.Quote(wanted)} was found, but a part of the list of modules could not be read",
                (s.Reader is RemoteReader ? "call again" : "the dump lacks memory: take a full one") + "; " + similar);
        }
        if (isUntold)
        {
            throw new OpException("read_failed", $"no module {Text.Quote(wanted)} was found, but the target does not give the names of all assemblies",
                "in action='modules' these have assembly_name null: pass the base address of the one that you mean; " + similar);
        }
        throw new OpException("module_not_found", $"no module {Text.Quote(wanted)} is loaded"
            + (built != 0 ? $"; {built} more without a name {BuiltAtRunTime}" : ""), similar);
    }

    /// <summary>The same as <see cref="FileOf"/> for an answer: it counts when the name could not be read.</summary>
    public static string? NameOf(Session s, ClrModule module) => s.NameOf(module) is null ? null : FileOf(module);

    /// <summary>What the file of a module is called; for one that never was a file, what its assembly is called.</summary>
    public static string? FileOf(ClrModule module) =>
        module.Name is not string name ? null : IsDisplayName(name) ? name[..name.IndexOf(',', StringComparison.Ordinal)] : RuntimeNames.Leaf(name);

    /// <summary>The modules of a runtime, each once: several domains may share one.</summary>
    public static ClrModule[] List(Session s, ClrRuntime runtime)
    {
        ClrModule[] all = runtime.EnumerateModules().ToArray();
        s.CheckCount(all.Length, TargetReader.Limits.MaxModules);
        return all.Where(m => m.ImageBase != 0).DistinctBy(m => m.ImageBase).Concat(all.Where(m => m.ImageBase == 0)).ToArray();
    }

    /// <summary>Why a module has no file that could be saved; null when it has one.</summary>
    public static OpException? WhyNot(ClrModule module)
    {
        if (!module.IsDynamic && module.ImageBase != 0)
            return null;
        string name = FileOf(module) is string known ? Text.Quote(known) : "this module";
        return module.IsDynamic
            ? new OpException("not_supported", $"{name} {BuiltAtRunTime}",
                "its compiled methods can be looked at: stack and method_at name them with their machine code")
            : new OpException("read_failed", $"the target does not say where {name} lies");
    }

    /// <summary>Whether what an assembly calls itself tells more than the name of its module. "App" and "App.dll" are the same.</summary>
    public static bool IsOtherName(ClrModule module, string assembly) =>
        !(FileOf(module) is string name && (Is(name, assembly) || Is(Path.GetFileNameWithoutExtension(name), assembly)));

    /// <summary>Whether somebody means this module with a name of a file or an assembly, with or without the ending.</summary>
    public static bool IsCalled(ClrModule module, string? assembly, string wanted) =>
        Is(FileOf(module), wanted) || Is(module.Name, wanted) || Is(module.AssemblyName, wanted) || Is(assembly, wanted)
        || (FileOf(module) is string name && Is(Path.GetFileNameWithoutExtension(name), wanted))
        || (Path.GetExtension(wanted).ToLowerInvariant() is ".dll" or ".exe" && Is(assembly, Path.GetFileNameWithoutExtension(wanted)));

    /// <summary>.NET Framework calls an assembly that never was a file by its full name.</summary>
    private static bool IsDisplayName(string name) => name.Contains(", Version=", StringComparison.Ordinal);

    private static bool Is(string? name, string wanted) => string.Equals(name, wanted, StringComparison.OrdinalIgnoreCase);
}

/// <summary>Names that somebody may have meant.</summary>
internal static class Near
{
    /// <summary>
    /// The closest ones first: those with the same core, then those whose core contains it, then those with few other
    /// letters. <paramref name="core"/> is the part of a name that tells most.
    /// </summary>
    public static string[] To(string wanted, IEnumerable<string> names, int most, Func<string, string?> core)
    {
        string last = core(wanted) ?? wanted;
        var found = new List<(int Rank, int Distance, string Name)>();
        foreach (string name in names)
        {
            if (name.Length > Text.MaxLength)
                continue;
            string part = core(name) ?? name;
            int limit = Math.Max(1, last.Length / 3);
            if (part.Equals(last, StringComparison.OrdinalIgnoreCase))
                found.Add((0, Distance(wanted, name, wanted.Length), name));
            else if (last.Length > 2 && part.Contains(last, StringComparison.OrdinalIgnoreCase))
                found.Add((1, part.Length - last.Length, name));
            else if (Distance(last, part, limit) is int distance && distance <= limit)
                found.Add((2, distance, name));
        }
        return found.OrderBy(f => f.Rank).ThenBy(f => f.Distance).ThenBy(f => f.Name, StringComparer.Ordinal)
                    .Take(most).Select(f => f.Name).ToArray();
    }

    /// <summary>How many letters differ, without regard to case; more than <paramref name="limit"/> when it is more.</summary>
    internal static int Distance(string a, string b, int limit)
    {
        if (Math.Abs(a.Length - b.Length) > limit || a.Length > Text.MaxLength)
            return limit + 1;
        int[] above = new int[b.Length + 1], row = new int[b.Length + 1];
        for (int j = 0; j <= b.Length; j++)
            above[j] = j;
        for (int i = 1; i <= a.Length; i++)
        {
            row[0] = i;
            for (int j = 1; j <= b.Length; j++)
            {
                int change = char.ToUpperInvariant(a[i - 1]) == char.ToUpperInvariant(b[j - 1]) ? 0 : 1;
                row[j] = Math.Min(Math.Min(row[j - 1], above[j]) + 1, above[j - 1] + change);
            }
            (above, row) = (row, above);
        }
        return above[b.Length];
    }
}
