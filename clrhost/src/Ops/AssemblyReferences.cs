using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using ICSharpCode.Decompiler.Documentation;
using ICSharpCode.Decompiler.Metadata;
using ICSharpCode.Decompiler.TypeSystem;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>
/// The assemblies that the decompiled one refers to. They come from the memory of the same target, or are missing.
/// <para>
/// A reference is a name that the target chose. The decompiler's own resolver looks for a file of that name beside the
/// assembly, in the GAC and in the folders of .NET, all of it on this PC. This one never opens a file, and nothing is
/// ever fetched.
/// </para>
/// </summary>
internal sealed class AssemblyReferences(Func<string, MetadataFile?> load) : IAssemblyResolver
{
    private readonly Dictionary<string, MetadataFile?> _known = new(StringComparer.OrdinalIgnoreCase);
    private readonly SortedSet<string> _missing = new(StringComparer.Ordinal);

    /// <summary>The assembly itself. Only what it refers to directly can be missing.</summary>
    public MetadataFile? Main { get; set; }

    /// <summary>What was used, with the version that the target has.</summary>
    public IEnumerable<string> Used => _known.Values.OfType<MetadataFile>()
        .Select(f => $"{f.Name}, {f.Metadata.GetAssemblyDefinition().Version}").Order(StringComparer.Ordinal);

    public IEnumerable<string> Missing => _missing;

    /// <summary>For an assembly without a target: every reference is missing.</summary>
    public static AssemblyReferences None() => new(_ => null);

    /// <summary>For a module of a target: what its runtime has loaded, too.</summary>
    public static AssemblyReferences Of(Session s, ClrRuntime runtime)
    {
        ILookup<string, ClrModule>? modules = null;
        return new AssemblyReferences(name =>
        {
            modules ??= AssemblyModules.List(s, runtime).Where(m => m.MetadataAddress != 0 && AssemblyModules.NameOf(s, m) is not null)
                .ToLookup(SimpleNameOf, StringComparer.OrdinalIgnoreCase);
            return modules[name].Select(m => Load(s, m)).FirstOrDefault(f => f is not null
                && f.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        });
    }

    public MetadataFile? Resolve(IAssemblyReference reference)
    {
        if (!_known.TryGetValue(reference.Name, out MetadataFile? file))
            _known[reference.Name] = file = load(reference.Name);
        // The decompiler also asks for what other references lead to, and for a few that it would like to have.
        if (file is null && (reference as ICSharpCode.Decompiler.Metadata.AssemblyReference)?.ReferencingModule == Main)
            _missing.Add($"{reference.Name}, {reference.Version}");
        return file;
    }

    /// <summary>A further file of an assembly that has several. Its name comes from the target as well.</summary>
    public MetadataFile? ResolveModule(MetadataFile mainModule, string moduleName)
    {
        _missing.Add(moduleName);
        return null;
    }

    public Task<MetadataFile?> ResolveAsync(IAssemblyReference reference) => Task.FromResult(Resolve(reference));

    public Task<MetadataFile?> ResolveModuleAsync(MetadataFile mainModule, string moduleName) =>
        Task.FromResult(ResolveModule(mainModule, moduleName));

    public IDisposable? BeginSnapshot() => null;

    private static string SimpleNameOf(ClrModule module)
    {
        string name = AssemblyModules.FileOf(module)!;
        return Path.GetExtension(name).ToLowerInvariant() is ".dll" or ".exe" ? Path.GetFileNameWithoutExtension(name) : name;
    }

    /// <summary>The metadata of a loaded module; null when a part of it is missing.</summary>
    private static MetadataFile? Load(Session s, ClrModule module)
    {
        if (s.IsStopped || module.MetadataLength is 0 || module.MetadataLength > (ulong)AssemblyImage.MaxSize)
            return null;
        byte[] bytes = new byte[module.MetadataLength];
        s.Reader.Walk([new Extent(module.MetadataAddress, module.MetadataAddress + (uint)bytes.Length)]);
        int got = s.Reader.Read(module.MetadataAddress, bytes);
        s.Reader.Walk([]);
        if (got != bytes.Length)
            return null;
        try
        {
            var file = new MetadataFile(MetadataFile.MetadataFileKind.Metadata, "reference",
                MetadataReaderProvider.FromMetadataImage(ImmutableCollectionsMarshal.AsImmutableArray(bytes)));
            return file.IsAssembly ? file : null;
        }
        catch (Exception e) when (e is BadImageFormatException or ArgumentException or OverflowException)
        {
            Log.Write($"the metadata of {Text.Quote(module.Name)} is damaged: {Text.Quote(e.Message)}");
            return null;
        }
    }
}

/// <summary>
/// No documentation. Without this the decompiler looks for an .xml file with the name of the assembly, first in the
/// current folder and then in those of .NET on this PC, and puts what it finds there into the text.
/// </summary>
internal sealed class NoDocumentation : IDocumentationProvider
{
    public string? GetDocumentation(IEntity entity) => null;
}
