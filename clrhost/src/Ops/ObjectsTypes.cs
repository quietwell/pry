using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>A type that a name leads to.</summary>
/// <param name="Name">Its name in the metadata.</param>
/// <param name="Type">Null when the program has not used it yet, so that the runtime knows nothing of it.</param>
internal sealed record NamedType(ClrModule Module, int Token, string Name, ClrType? Type)
{
    public bool IsGeneric => Name.Contains('`');
}

/// <summary>
/// Finds types by name. ClrMD knows a generic type with its arguments only if it has come across it, so those
/// are looked for in the memory where the runtime keeps its types.
/// </summary>
internal sealed class ObjectsTypes(ObjectsLook look)
{
    private const int MaxScanned = 256 << 20;

    private Extent[]? _typeMemory;
    private HashSet<ulong>? _modules;
    private Dictionary<ulong, OwnName>? _assemblies;        // by module: what its assembly calls itself

    /// <summary>
    /// The types with one of these names, given as keys without type arguments, in all modules. A name can be
    /// there several times: in two modules, or in two domains of .NET Framework.
    /// </summary>
    /// <param name="module">Only in this module or domain; empty for all.</param>
    public List<NamedType> Find(IReadOnlySet<string> keys, string module = "")
    {
        var found = new List<NamedType>();
        ClrModule[] modules = look.Runtime.EnumerateModules().ToArray();
        look.Session.CheckCount(modules.Length, TargetReader.Limits.MaxModules);
        foreach (ClrModule each in modules)
        {
            if (look.Session.IsStopped)
                break;
            if (module.Length != 0 && !IsNamed(each, module))
                continue;
            if (look.MetadataOf(each) is ObjectsMetadata metadata)
            {
                int[] tokens = keys.SelectMany(metadata.Find).ToArray();
                if (tokens.Length == 0)
                    continue;
                Dictionary<int, ulong> known = each.EnumerateTypeDefToMethodTableMap().DistinctBy(t => t.Token).ToDictionary(t => t.Token, t => t.MethodTable);
                foreach (int token in tokens)
                {
                    ClrType? type = known.GetValueOrDefault(token) is not 0 and ulong table ? look.Heap.GetTypeByMethodTable(table) : null;
                    found.Add(new NamedType(each, token, metadata.NameOf(token) ?? "", type));
                }
            }
            else if (each.IsDynamic)
            {
                foreach ((ulong table, int token) in each.EnumerateTypeDefToMethodTableMap())
                {
                    if (look.Heap.GetTypeByMethodTable(table) is ClrType type && look.NameOf(type) is string name
                        && keys.Contains(ObjectsNames.OpenKey(ObjectsNames.Key(name))))
                        found.Add(new NamedType(each, token, name, type));
                }
            }
        }
        return found;
    }

    /// <summary>
    /// Whether somebody means this module: by its name or that of its assembly, by its address, or by its domain.
    /// </summary>
    public bool IsNamed(ClrModule module, string name) => IsCalled(module, name) || IsNamed(module.AppDomain, name);

    /// <summary>
    /// Whether somebody means what a module has in a domain. .NET Framework calls the first domain like the program, so the
    /// name of a module means it in all domains, also when one of them has the same name.
    /// </summary>
    public bool IsMeant(ClrModule module, ClrAppDomain domain, string place) =>
        place.Length == 0 || IsCalled(module, place) || IsNamed(domain, place);

    private bool IsCalled(ClrModule module, string name)
    {
        if (name.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(name.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong address))
            return address != 0 && (address == module.ImageBase || address == module.Address);
        return AssemblyModules.IsCalled(module, AssemblyOf(module).Name, name);
    }

    /// <summary>
    /// What the assembly of a module calls itself. That this is missing for one module is no gap in an answer about another
    /// one, so it is not counted here: see <see cref="CheckNames"/>.
    /// </summary>
    public OwnName AssemblyOf(ClrModule module)
    {
        if (_assemblies is null)
        {
            _assemblies = [];
            look.Session.PlacesOf(look.Runtime);        // first: whoever comes later does not see what is missing in the list
            look.Reader.Trial(() =>
            {
                foreach (ClrModule[] some in look.Runtime.EnumerateModules().DistinctBy(m => m.Address).Chunk(AssemblyNames.AtOnce))
                {
                    foreach ((ClrModule each, OwnName own) in some.Zip(AssemblyNames.Read(look.Session, some)))
                        _assemblies[each.Address] = own;
                }
                return false;
            });
        }
        return _assemblies.GetValueOrDefault(module.Address);
    }

    /// <summary>Notes a hole when somebody has asked for a module by name, and what the assembly of one is called could not be read.</summary>
    public void CheckNames()
    {
        foreach ((ulong module, OwnName _) in _assemblies?.Where(a => !a.Value.IsTold) ?? [])
            look.Reader.Miss(Gap.Metadata, module);
    }

    /// <summary>Two domains can have the same name, so the number of a domain can follow it.</summary>
    public static bool IsNamed(ClrAppDomain domain, string name) => domain.Name == name || $"{domain.Name}#{domain.Id}" == name;

    /// <summary>What tells a module from another one of the same name, as the list of modules has it.</summary>
    public static string BaseOf(ClrModule module) => Text.Hex(module.ImageBase != 0 ? module.ImageBase : module.Address);

    /// <summary>
    /// Whether there is a module or a domain that somebody can mean with this. If one was found, another of the same name may
    /// be missing.
    /// </summary>
    public bool IsPlace(string name)
    {
        bool isPlace = look.Runtime.AppDomains.Any(d => IsNamed(d, name)) || look.Runtime.EnumerateModules().Any(m => IsNamed(m, name));
        if (isPlace)
            look.Session.CheckModules(look.Runtime);
        return isPlace;
    }

    /// <summary>What to say when nothing is called like what stands before the exclamation mark.</summary>
    public ObjectsRefusal NoPlace(string name)
    {
        IEnumerable<string?> names = look.Runtime.EnumerateModules().SelectMany(m => new[] { AssemblyModules.FileOf(m),
                AssemblyOf(m).Name is string own && AssemblyModules.IsOtherName(m, own) ? own : null })
            .Concat(look.Runtime.AppDomains.Select(ObjectsLook.NameOf));
        return new ObjectsRefusal("type_not_found", $"no module, assembly or application domain is called {Text.Quote(name)}", Advice("", name, ""))
            .With("similar", Near.To(name, names.OfType<string>().Distinct(), 8, System.IO.Path.GetFileNameWithoutExtension));
    }

    /// <summary>
    /// Takes a name like <c>app.dll!MyApp.Settings</c> apart. A domain can be called anything, and an exclamation mark
    /// can be in the name of a type, too, so only what is there counts. <c>Unknown</c> is what looks like a place and is none.
    /// </summary>
    public static (string Place, string Name, string Unknown) Split(string text, Func<string, bool> isPlace)
    {
        const int MaxMarks = 16;
        int mark = text.IndexOf('!');
        for (int i = 0; i < MaxMarks && mark >= 0; i++)
        {
            if (mark > 0 && isPlace(text[..mark]))
                return (text[..mark], text[(mark + 1)..], "");
            mark = text.IndexOf('!', mark + 1);
        }
        return ("", text, text.IndexOfAny(['!', '[', '"', '<']) is > 0 and int first && text[first] == '!' ? text[..first] : "");
    }

    /// <summary>What to say when there is no type of a name, if the way it is written may be the reason.</summary>
    public static string Advice(string name, string unknown, string usual) =>
        name.Contains("::", StringComparison.Ordinal) ? $"names in .NET have a dot, or a plus before a nested type, and no \"::\": {Text.Quote(name.Replace("::", ".", StringComparison.Ordinal))}"
        : unknown.Length != 0 ? "modules lists the modules; before the exclamation mark can be the name of one or of its assembly, its base address, or the name of an application domain" : usual;

    /// <summary>
    /// All the types that the program has made of a generic one, by going through the memory in which the
    /// runtime makes types. Null when this cannot be done with this runtime.
    /// </summary>
    public List<ClrType>? Closed(NamedType generic)
    {
        // Where a type says which module and which line of its table it is from. That it is so in this
        // runtime shows in the generic type itself: ClrMD has found it, and it has to be found here again.
        // In .NET Framework it is the module with the argument, if that comes from another one.
        uint pointer = look.PointerSize;
        int moduleAt = pointer == 8 ? 0x18 : 0x14, size = moduleAt + (int)pointer;
        if (generic.Type is not ClrType known || known.MethodTable == 0)
            return null;
        byte[] own = new byte[size];
        if (look.Reader.Read(known.MethodTable, own) != size || PointerAt(own, moduleAt) != generic.Module.Address)
            return null;

        _modules ??= look.Runtime.EnumerateModules().Select(m => m.Address).ToHashSet();
        var found = new List<ClrType>();
        bool isKnownFound = false;
        byte[] page = new byte[PageCache.PageSize + size];
        TypeMemory();
        look.Reader.Walk(_typeMemory!);
        foreach (Extent range in _typeMemory!)
        {
            int carried = 0;
            bool isGone = false;
            for (ulong at = range.Start; at < range.End && !look.Session.IsStopped; at += PageCache.PageSize)
            {
                int got = 0;
                // Only the first part of a range is in use, and nothing says how much. So a refused page is no hole,
                // unless something follows it.
                look.Reader.WithDecoy(at, () => got = look.Reader.Read(at, page.AsSpan(carried, (int)Math.Min(PageCache.PageSize, range.End - at))));
                if (got == 0)
                {
                    (isGone, carried) = (true, 0);
                    continue;
                }
                if (isGone)
                    look.Reader.Miss(Gap.Refused);
                isGone = false;
                int end = carried + got;
                ulong start = at - (uint)carried;
                int i = 0;
                for (; i + size <= end; i += (int)pointer)
                {
                    if (RowOf(page.AsSpan(i)) != RowOf(own) || !IsFrom(PointerAt(page.AsSpan(i), moduleAt), generic.Module))
                        continue;
                    if (look.Heap.GetTypeByMethodTable(start + (uint)i) is not ClrType type || type.MetadataToken != generic.Token
                        || type.Module?.Address != generic.Module.Address)
                        continue;
                    if (type.MethodTable == known.MethodTable)
                        isKnownFound = true;
                    else if (!look.IsOpen(type))
                        found.Add(type);
                }
                carried = end - i;
                page.AsSpan(i, carried).CopyTo(page);
            }
        }
        look.Reader.Walk([]);
        return isKnownFound || found.Count != 0 ? found.DistinctBy(t => t.MethodTable).ToList() : null;
    }

    /// <summary>The type with exactly these arguments, for the values in its static fields.</summary>
    public static IEnumerable<ClrType> WithArguments(ObjectsLook look, IEnumerable<ClrType> closed, string key) =>
        closed.Where(t => look.NameOf(t) is string name && !name.Contains("System.__Canon", StringComparison.Ordinal) && ObjectsNames.Key(name) == key);

    /// <summary>A type with the same layout as this generic struct: the shared one will do, whose references are not told apart.</summary>
    public ClrType? FindLayout(string name)
    {
        string open = ObjectsNames.OpenKey(ObjectsNames.Key(name));
        foreach (NamedType generic in Find(new HashSet<string> { open }))
        {
            if (Closed(generic)?.Find(t => look.AreEqual(look.NameOf(t), name)) is ClrType type)
                return type;
        }
        return null;
    }

    /// <summary>The generic types with this name, given without the number of their parameters.</summary>
    public List<NamedType> FindGeneric(string key, string module)
    {
        var keys = look.Runtime.EnumerateModules().SelectMany(m => look.MetadataOf(m)?.NamesFrom(key + "`") ?? [])
            .Where(k => !k.AsSpan(key.Length + 1).ContainsAnyExceptInRange('0', '9')).ToHashSet();
        return keys.Count == 0 ? [] : Find(keys, module);
    }

    /// <summary>Names that somebody may have meant.</summary>
    public string[] Similar(string name)
    {
        string open = ObjectsNames.OpenKey(ObjectsNames.Key(name));
        string last = open[(open.LastIndexOf('.') + 1)..].Split('`')[0];
        return last.Length == 0 ? [] : look.Runtime.EnumerateModules()
            .SelectMany(m => look.MetadataOf(m)?.Similar(last) ?? [])
            .Distinct().Take(8).Select(Text.Cut).ToArray();
    }

    private bool IsFrom(ulong address, ClrModule module) => address == module.Address || (look.IsFramework && _modules!.Contains(address));

    private void TypeMemory()
    {
        if (_typeMemory is not null)
            return;
        ulong total = 0;
        _typeMemory = look.Runtime.EnumerateClrNativeHeaps()
            .Where(h => h.Kind == NativeHeapKind.HighFrequencyHeap && h.MemoryRange.Length > 0)
            .Select(h => new Extent(h.MemoryRange.Start, h.MemoryRange.End)).Distinct()
            .OrderBy(e => e.Start).TakeWhile(e => (total += e.End - e.Start) <= MaxScanned).ToArray();
        if (total > MaxScanned)
            look.Reader.Miss(Gap.Unsupported);
    }

    private ulong PointerAt(ReadOnlySpan<byte> bytes, int at) =>
        look.PointerSize == 8 ? BitConverter.ToUInt64(bytes[at..]) : BitConverter.ToUInt32(bytes[at..]);

    /// <summary>The number of the type in its module's table.</summary>
    private uint RowOf(ReadOnlySpan<byte> type) =>
        look.IsFramework ? BitConverter.ToUInt16(type[10..]) : BitConverter.ToUInt32(type[8..]) >> 8;
}

/// <summary>A refusal that depends on what is in the target. It belongs into the answer, so that it can be checked like one.</summary>
internal sealed class ObjectsRefusal(string kind, string error, string hint = "") : Exception(error)
{
    public string Kind => kind;

    public string Hint => hint;

    /// <summary>What is there instead, like the names of fields.</summary>
    public Dictionary<string, object?> There { get; } = [];

    public ObjectsRefusal With(string key, object? value)
    {
        There[key] = value;
        return this;
    }

    public object ToAnswer() => new { kind, error = Text.Cut(Message), hint = Text.Cut(hint), there = There };
}
