using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The assemblies that a runtime has loaded, also those that never were a file.</summary>
internal sealed class Modules : IOp
{
    public string Name => "modules";

    public object Run(Session s, JsonElement args)
    {
        var rows = new RowList(s.Reader);
        s.Attempt(() =>
        {
            ClrRuntime runtime = s.Runtime(args);
            ClrModule[] modules = runtime.EnumerateModules().ToArray();
            // ClrMD puts something else in the place of a name or number that it cannot get, and does not say so.
            bool listIsWhole = s.Reader.Failures == 0;
            s.CheckCount(modules.Length, TargetReader.Limits.MaxModules);
            foreach (ClrModule[] some in modules.Chunk(AssemblyNames.AtOnce))
            {
                // The first look at a module makes ClrMD ask for all that the runtime knows of it. Only then can be seen
                // whether something was missing.
                var known = new List<(ClrModule Module, bool IsWhole)>();
                foreach (ClrModule module in some)
                {
                    s.AttemptOne(() =>
                    {
                        long failures = s.Reader.Failures;
                        _ = module.ImageBase;
                        known.Add((module, listIsWhole && s.Reader.Failures == failures));
                    });
                }
                OwnName[] names = AssemblyNames.Read(s, known.ConvertAll(k => k.Module));
                for (int i = 0; i < known.Count && !s.IsStopped && !rows.IsFull; i++)
                {
                    int at = i;
                    s.AttemptOne(() =>
                    {
                        Row row = Describe(s, known[at].Module, names[at], known[at].IsWhole);
                        if (!s.IsStopped)
                            rows.Add(row);
                    });
                }
            }
        });
        return new { rows };
    }

    /// <param name="s">The session.</param>
    /// <param name="module">The module.</param>
    /// <param name="own">What its assembly calls itself.</param>
    /// <param name="isWhole">Whether nothing was missing when the list, and what the runtime knows of this module, was read.</param>
    private static Row Describe(Session s, ClrModule module, OwnName own, bool isWhole)
    {
        bool hasImage = module.ImageBase != 0;
        long failures = s.Reader.Failures;
        ulong size = hasImage ? Session.SizeOf(module) : 0;
        if (s.Reader.Failures != failures)
            size = 0;                               // taken from the headers, of which a part is missing
        string? pdb = hasImage ? PdbOf(s.Reader, module) : null;
        // A program can overwrite its headers, so that nobody can save it. Then they do not tell what they told the runtime.
        if (hasImage && (size == 0 || !PortableExecutable.IsImage(s.Reader, module.ImageBase)))
            s.Reader.MissUnlessExplained(failures);
        if (hasImage && module.MetadataAddress == 0 && isWhole)
            s.MissName();                           // each assembly has metadata
        if (!isWhole && module.Layout == ModuleLayout.Unknown && IsCore(module))
            size = 0;
        string? assembly = module.AssemblyName;
        if (!isWhole && assembly is not null && !Path.IsPathFullyQualified(assembly))
            assembly = null;
        // Several domains can share a module; it is named with the first one whose list can be read.
        string? domain = isWhole || IsCore(module) ? module.AppDomain.Name : null;

        Row row = new Row()
            .Text("name", module.Name is string name ? RuntimeNames.Leaf(name) : null)
            .Text("assembly", assembly);
        // Tools that merge or hide assemblies leave modules that are all called the same.
        if (!own.IsTold)
            row.Set("assembly_name", null);         // which is not the same as no other name
        else if (own.Name is not null && AssemblyModules.IsOtherName(module, own.Name))
            row.Text("assembly_name", own.Name);
        row.Address("base", module.ImageBase)
            .Set("size", size is > 0 and <= uint.MaxValue ? size : null)
            .Set("layout", module.Layout switch { ModuleLayout.Mapped => "mapped", ModuleLayout.Flat => "flat", _ => null })
            .Set("dynamic", module.IsDynamic ? true : isWhole || hasImage ? false : null)
            .Set("in_memory", IsInMemory(s, module, isWhole))
            .Address("metadata_va", module.MetadataAddress)
            .Set("metadata_size", module.MetadataAddress != 0 ? module.MetadataLength : null)
            .Text("app_domain", domain is { Length: > 0 } ? domain : null)
            .Text("pdb", pdb);
        bool? isUnloaded = s.IsUnloaded(module);
        if (isUnloaded != false)
            row.Set("dynamic", null).Set("in_memory", null);        // it may have been a file
        return isUnloaded == true ? row.Set("kind", "unloaded") : row;
    }

    /// <summary>
    /// The file with the debugging information, as the headers name it. ClrMD reads as much as fits into a
    /// borrowed buffer, not as much as the name is long. Behind a name at the end of a section that is a page
    /// which never was there, and then nothing is missing.
    /// </summary>
    private static string? PdbOf(TargetReader reader, ClrModule module)
    {
        string? path = null;
        reader.Trial(() =>
        {
            long failures = reader.Failures;
            path = module.Pdb?.Path;
            if (reader.Failures == failures)
                return true;
            if (path is not null && reader.Failures == failures + 1 && IsNameAt(reader, reader.LastShort, path))
                return false;
            path = null;
            return true;
        });
        return path;
    }

    /// <summary>Whether this name, with the zero at its end, is what lies there: then the read that ended too early was for it.</summary>
    private static bool IsNameAt(TargetReader reader, ulong address, string name)
    {
        byte[] bytes = new byte[name.Length + 1];               // as ClrMD does it: one character for each byte
        return reader.Read(address, bytes) == bytes.Length && Encoding.ASCII.GetString(bytes) == name + '\0';
    }

    /// <summary>
    /// Whether a module never was a file. No runtime says so directly, and the name does not prove it: the
    /// author of an assembly chooses what it is called. Null when it cannot be told.
    /// </summary>
    private static bool? IsInMemory(Session s, ClrModule module, bool isWhole)
    {
        if (module.IsDynamic)
            return true;
        if (s.Reader.IsLoadedModule(module.ImageBase))
            return false;
        if (!isWhole || module.Name is not string name)
            return null;
        bool hasPath = Path.IsPathFullyQualified(name)
            && !name.Contains(", Version=", StringComparison.Ordinal);      // .NET Framework gives the full name of the assembly
        if (module.AppDomain.Runtime.ClrInfo.IsSingleFile)
            return hasPath ? false : null;      // the program's own assemblies are parts of one file, and look the same
        return !hasPath || (IsCore(module) && module.Layout == ModuleLayout.Flat);
    }

    private static bool IsCore(ClrModule module) => module.AppDomain.Runtime.ClrInfo.Flavor == ClrFlavor.Core;
}
