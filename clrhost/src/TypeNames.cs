using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Reflection;
using System.Text;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.AbstractDac;
using FieldInfo = Microsoft.Diagnostics.Runtime.AbstractDac.FieldInfo;
using MethodInfo = Microsoft.Diagnostics.Runtime.AbstractDac.MethodInfo;
using TypeInfo = Microsoft.Diagnostics.Runtime.AbstractDac.TypeInfo;

namespace Pry.ClrHost;

/// <summary>
/// Names types where ClrMD names them wrong or knows no limit. It stands between ClrMD and the part of ClrMD that asks the
/// debugging DLL, because ClrMD uses names itself, long before somebody here asks for one.
/// <list type="bullet">
/// <item>The debugging DLL has no name for a type that was made at run time. ClrMD looks into the metadata then, and
/// writes a type inside of others from the inside to the outside, and most of them several times: N2+N1+N0+N0. The
/// text doubles with each level. And of a type with arguments it writes the definition alone, List&lt;T1&gt;, as if all types that are
/// made of it were the same. So the arguments are taken from the type here.</item>
/// <item>The text also doubles with each level of P&lt;P&lt;..., ...&gt;, P&lt;..., ...&gt;&gt;, although the runtime has each of
/// these types only once. Thirty lines of a program make a type whose name has gigabytes, and the debugging DLL writes it
/// to its end. Of such a name only the beginning is written here.</item>
/// <item>If one page of the metadata of a module is missing, the debugging DLL of .NET Framework has a name for none of its
/// types and methods, and each question costs as much memory as all of the metadata: see <see cref="WastedMemory"/>. So
/// it is asked once for each module; after that they have no name for the same reason. After a stop all reads fail, and
/// nobody asks it at all.</item>
/// </list>
/// </summary>
internal sealed class TypeNames : IAbstractTypeHelpers
{
    /// <summary>More than is ever shown of a name.</summary>
    public const int MaxLength = 2 * Text.MaxLength;

    private const string Cut = "...0x";
    private const int MaxLevels = 1024;             // of types inside of others
    private const int MaxTypes = 1024;              // in one name: with their separators they are longer than MaxLength
    private const int MaxArguments = 256;
    private const ulong IsDescription = 2;

    private static readonly Func<string, string> s_parse = FindParser();

    private readonly IAbstractTypeHelpers _inner;
    private readonly IAbstractModuleHelpers _modules;
    private readonly IAbstractMethodLocator _methods;
    private readonly TargetReader _reader;
    private int _depth;
    private readonly bool _isFramework;
    private readonly Dictionary<ulong, ulong> _holes = new();       // by module: the first address of its metadata that is missing
    private readonly HashSet<ulong> _looked = [];                   // the modules whose metadata was looked at

    private TypeNames(IServiceProvider services, TargetReader reader, bool isFramework)
    {
        _isFramework = isFramework;
        _inner = Get<IAbstractTypeHelpers>(services);
        _modules = Get<IAbstractModuleHelpers>(services);
        _methods = Get<IAbstractMethodLocator>(services);
        _reader = reader;
    }

    /// <summary>
    /// Takes the place in a new runtime. Two private fields of ClrMD lead there, which is why its version is pinned; the
    /// interfaces are public. A test notices when they have changed.
    /// </summary>
    public static TypeNames Install(ClrRuntime runtime, TargetReader reader)
    {
        const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
        var services = (IServiceProvider?)typeof(ClrRuntime).GetField("_services", Private)?.GetValue(runtime);
        System.Reflection.FieldInfo? place = services?.GetType().GetField("_typeHelper", Private);
        if (services is null || place is null)
            throw new NotSupportedException("this ClrMD keeps its helpers for types somewhere else");
        var names = new TypeNames(services, reader, runtime.ClrInfo.Flavor == ClrFlavor.Desktop);
        place.SetValue(services, names);
        return names;
    }

    /// <summary>Starts a new call: what was missing may be there now.</summary>
    public void Begin()
    {
        _holes.Clear();
        _looked.Clear();
    }

    /// <summary>
    /// Whether a name is only the beginning of one. It ends with the address of the type, so that no other type has the same;
    /// that is never shown.
    /// </summary>
    public static bool IsCut(string name) => name.Length > MaxLength && name.AsSpan(MaxLength).StartsWith(Cut, StringComparison.Ordinal);

    public string? GetTypeName(ulong module, ulong methodTable, int token)
    {
        // What the runtime makes for itself has no row in the metadata, and a name all the same.
        bool hasRow = (token & 0xFFFFFF) != 0 || ArgumentsOf(methodTable).Length != 0;
        if (HasNoNames(methodTable, hasRow))
            return null;
        if (!IsEndless(methodTable))
        {
            long failures = _reader.Failures;
            string? name = NameOf(module, methodTable, token);
            if (name is null)
                FindHoles(methodTable, failures);
            return name;
        }
        var text = new StringBuilder();
        return Write(text, methodTable, new Dictionary<ulong, int>()) && text.Length > MaxLength
            ? $"{text.ToString(0, MaxLength)}{Cut}{methodTable:x}" : null;
    }

    private string? NameOf(ulong module, ulong methodTable, int token) =>
        _inner.GetTypeName(0, methodTable, 0)       // without a module ClrMD does not look into the metadata
        ?? NameFromParts(module, methodTable, token);

    /// <summary>Null, too, for a method whose type has a name that is only written in part.</summary>
    public string? GetMethodSignature(ulong methodDesc)
    {
        ulong type = _methods.GetMethodHandleContainingType(methodDesc);
        bool hasRow = _holes.Count == 0 || !_methods.GetMethodInfo(methodDesc, out MethodInfo method) || (method.Token & 0xFFFFFF) != 0;
        if (HasNoNames(type, hasRow) || IsEndless(type))
            return null;
        long failures = _reader.Failures;
        string? signature = _inner.GetMethodSignature(methodDesc);
        FindHoles(type, failures);                  // the DLL has other words than none for a method without a name
        return signature;
    }

    // -------------------------------------------- incomplete metadata ----

    /// <summary>
    /// Whether it is known already that the debugging DLL cannot name a type, because the metadata of its module, or of the
    /// module of a type argument, is incomplete. That is counted each time, as if the DLL had tried.
    /// </summary>
    /// <param name="methodTable">The type.</param>
    /// <param name="hasRow">Whether what is to be named is in the metadata.</param>
    private bool HasNoNames(ulong methodTable, bool hasRow)
    {
        if (_reader.Stop != StopReason.None)
            return true;
        if (_holes.Count == 0 || !hasRow)
            return false;
        foreach (ulong module in ModulesOf(methodTable))
        {
            if (_holes.TryGetValue(module, out ulong hole))
            {
                Miss(hole);
                return true;
            }
        }
        return false;
    }

    /// <summary>Finds out whether incomplete metadata is why there was no name.</summary>
    /// <param name="failures">As many as there were before the DLL was asked.</param>
    private void FindHoles(ulong methodTable, long failures)
    {
        if (!_isFramework || _reader.Failures == failures || _reader.Stop != StopReason.None)
            return;
        foreach (ulong module in ModulesOf(methodTable))
        {
            if (_looked.Add(module) && HoleOf(module) is not 0 and ulong hole)
                Miss(_holes[module] = hole);
        }
    }

    private ulong HoleOf(ulong module)
    {
        const ulong Part = 0x10000, Most = 128 << 20;
        ClrModuleInfo info = _modules.GetModuleInfo(module);
        ulong start = info.MetadataAddress, size = info.MetadataSize, hole = 0;
        if (info.IsDynamic || size is 0 or > Most || !_reader.CanExist(start) || !_reader.CanExist(start + size - 1))
            return 0;
        _reader.Trial(() =>
        {
            byte[] part = new byte[Part];
            for (ulong at = 0; at < size && hole == 0; at += Part)
            {
                int count = (int)Math.Min(Part, size - at), got = _reader.Read(start + at, part.AsSpan(0, count));
                if (got != count)
                    hole = start + at + (uint)got;
            }
            return false;
        });
        return _reader.Stop == StopReason.None ? hole : 0;
    }

    private void Miss(ulong hole)
    {
        _reader.Read(hole, out byte _);
        _reader.MissMetadata();
    }

    /// <summary>
    /// The modules that a name of a type comes from: its own one, and those of its arguments. Not every argument is a type,
    /// so what cannot be read here is no hole.
    /// </summary>
    private HashSet<ulong> ModulesOf(ulong methodTable)
    {
        var modules = new HashSet<ulong>();
        var known = new HashSet<ulong>();
        var open = new Stack<ulong>([methodTable]);
        _reader.Trial(() =>
        {
            while (known.Count < MaxTypes && open.TryPop(out ulong next))
            {
                if (next == 0 || !known.Add(next))
                    continue;
                if (_inner.GetTypeInfo(next, out TypeInfo type) && type.ModuleAddress != 0)
                    modules.Add(type.ModuleAddress);
                foreach (ulong argument in ArgumentsOf(next))
                    open.Push(argument);
            }
            return false;
        });
        return modules;
    }

    // ------------------------------------------------- made at run time ----

    /// <summary>
    /// The name of a type for which the debugging DLL has none, from the metadata and its arguments. An argument that has no name
    /// itself becomes a question mark, so that this never looks like another type. Null when not even the definition has a name, and
    /// when something could not be read.
    /// </summary>
    internal string? NameFromParts(ulong module, ulong methodTable, int token)
    {
        const uint HasComponentSize = 0x80000000, CategoryMask = 0xE0000, Vector = 0xA0000, Array = 0x80000, GenericsMask = 0x30, IsDefinition = 0x30;
        const int MaxDepth = 64;                    // of types in types; what is deeper becomes a question mark
        if (_depth == MaxDepth || !_reader.Read(methodTable, out uint flags))
            return null;
        _depth++;
        try
        {
            if ((flags & HasComponentSize) != 0 && (flags & CategoryMask) is Vector or Array)
            {
                return HandlesOf(methodTable, isNeeded: true) is [ulong item] && NameOfHandle(item) is string of
                    && BracketsOf(methodTable, (flags & CategoryMask) == Vector) is string brackets ? of + brackets : null;
            }
            if (NameInMetadata(module, token) is not string definition)
                return null;
            if ((flags & HasComponentSize) != 0 || (flags & GenericsMask) == 0)
                return definition;
            if ((flags & GenericsMask) == IsDefinition)
                return s_parse(definition);
            ulong[] arguments = HandlesOf(methodTable, isNeeded: true);
            var text = new StringBuilder();
            return arguments.Length != 0 && Write(text, definition, arguments.Length, i => text.Append(NameOfHandle(arguments[i]) ?? "?") is not null)
                ? text.ToString() : null;
        }
        finally
        {
            _depth--;
        }
    }

    /// <summary>What a type is called that is a part of another one: given by its method table or, for some arrays in .NET Framework, by a description.</summary>
    private string? NameOfHandle(ulong handle)
    {
        const byte Array = 0x14, Vector = 0x1D;
        const int MaxLevels = 32;
        uint pointer = (uint)_reader.PointerSize;
        string brackets = "";
        for (int level = 0; (handle & IsDescription) != 0; level++)
        {
            ulong at = handle & ~IsDescription;     // its kind, the method table that all such arrays share, and the type of the items
            if (level == MaxLevels || !_reader.Read(at, out byte kind) || kind is not (Array or Vector) || !_reader.ReadPointer(at + pointer, out ulong shared)
                || BracketsOf(shared, kind == Vector) is not string own || !_reader.ReadPointer(at + 2 * pointer, out handle))
                return null;
            brackets = own + brackets;
        }
        return _inner.GetTypeInfo(handle, out TypeInfo type) && NameOf(type.ModuleAddress, handle, type.MetadataToken) is string name ? name + brackets : null;
    }

    /// <summary>[], [,] and so on, or [*] for one dimension with a lower bound. Such an object has room for the length and the lower bound of each dimension.</summary>
    private string? BracketsOf(ulong methodTable, bool isVector)
    {
        const uint MaxRank = 32;
        if (isVector)
            return "[]";
        uint others = 3 * (uint)_reader.PointerSize;
        if (!_reader.Read(methodTable + 4, out uint size) || size < others + 8 || (size - others) / 8 > MaxRank)
            return null;
        uint rank = (size - others) / 8;
        return rank == 1 ? "[*]" : $"[{new string(',', (int)rank - 1)}]";
    }

    /// <summary>Outer+Inner. Null when a part of it cannot be read.</summary>
    private string? NameInMetadata(ulong module, int token)
    {
        if (module == 0 || _modules.GetMetadataReader(module) is not IAbstractMetadataReader metadata)
            return null;
        var names = new List<string>();
        for (int enclosing = token; enclosing != 0;)
        {
            if (names.Count == MaxLevels || !metadata.GetTypeDefInfo(enclosing, out TypeDefInfo type) || string.IsNullOrWhiteSpace(type.Name))
                return null;
            names.Add(type.Name);
            if (!metadata.GetNestedClassToken(enclosing, out int next) || next == enclosing)
                break;
            enclosing = next;
        }
        if (names.Count == 0)
            return null;
        var text = new StringBuilder();
        for (int i = names.Count - 1; i >= 0 && text.Length <= MaxLength; i--)
            text.Append(text.Length == 0 ? "" : "+").Append(names[i]);
        return text.ToString();
    }

    // ----------------------------------------------- types of many types ----

    private bool IsEndless(ulong methodTable)
    {
        if (methodTable == 0 || ArgumentsOf(methodTable).Length == 0)
            return false;
        return Count(methodTable, new Dictionary<ulong, int>(), 0) > MaxTypes;
    }

    /// <summary>How many types there are in the name of a type, up to a little more than the limit.</summary>
    private int Count(ulong methodTable, Dictionary<ulong, int> known, int depth)
    {
        const int TooMany = MaxTypes + 1;
        if (known.TryGetValue(methodTable, out int count))
            return count;
        if (depth > MaxTypes || known.Count > MaxTypes)
            return TooMany;
        known[methodTable] = TooMany;               // for a type inside of itself
        count = 1;
        foreach (ulong argument in ArgumentsOf(methodTable))
            count = Math.Min(TooMany, count + Count(argument, known, depth + 1));
        return known[methodTable] = count;
    }

    /// <summary>
    /// The type arguments of a type, or the type of the items of an array; none for all other types, and when they cannot be
    /// read. The runtime has kept them in these places since .NET Framework 4; that they are not there makes no
    /// hole, because then the debugging DLL is asked for the name as usual.
    /// </summary>
    private ulong[] ArgumentsOf(ulong methodTable)
    {
        ulong[] found = HandlesOf(methodTable, isNeeded: false);
        _reader.Trial(() =>
        {
            found = Array.ConvertAll(found, Resolve);
            return false;
        });
        return found;
    }

    /// <summary>The same as the runtime has them.</summary>
    /// <param name="methodTable">The type.</param>
    /// <param name="isNeeded">Whether it is a hole when they cannot be read.</param>
    private ulong[] HandlesOf(ulong methodTable, bool isNeeded)
    {
        const uint HasComponentSize = 0x80000000, CategoryMask = 0xC0000, IsArray = 0x80000, GenericsMask = 0x30;
        uint pointer = (uint)_reader.PointerSize;
        ulong place = methodTable + 16 + 4 * pointer;
        ulong[] found = [];
        _reader.Trial(() =>
        {
            if (!_reader.Read(methodTable, out uint flags))
                return isNeeded;
            if ((flags & HasComponentSize) != 0)
            {
                if ((flags & CategoryMask) == IsArray && ReadHandle(place, out ulong item))
                    found = [item];
                return isNeeded;
            }
            if ((flags & GenericsMask) == 0 || !_reader.ReadPointer(place, out ulong dictionaries)
                || !_reader.Read(dictionaries - 4, out ushort levels) || !_reader.Read(dictionaries - 2, out ushort count)
                || levels == 0 || count is 0 or > MaxArguments || !ReadHandle(dictionaries + (levels - 1u) * pointer, out ulong own))
                return isNeeded;
            var arguments = new ulong[count];
            for (uint i = 0; i < count; i++)
            {
                if (!ReadHandle(own + i * pointer, out arguments[i]))
                    return isNeeded;
            }
            found = arguments;
            return isNeeded;
        });
        return found;
    }

    /// <summary>
    /// Reads a pointer to what a type is made of. In the native images of .NET Framework it can lie in another place, because it leads
    /// into another image: the lowest bit says so, and the address without it is that place. If the bit is there again, the
    /// runtime has not needed the type yet, and what is there is no address. False then, too, but nothing was refused.
    /// </summary>
    private bool ReadHandle(ulong place, out ulong handle)
    {
        const ulong IsElsewhere = 1;
        if (!_reader.ReadPointer(place, out handle) || ((handle & IsElsewhere) != 0 && !_reader.ReadPointer(handle - IsElsewhere, out handle)))
            return false;
        return handle != 0 && (handle & IsElsewhere) == 0;
    }

    /// <summary>.NET Framework describes an array that is an argument in another way, which leads to the type of its items.</summary>
    private ulong Resolve(ulong handle)
    {
        uint pointer = (uint)_reader.PointerSize;
        for (int depth = 0; (handle & IsDescription) != 0 && depth < MaxTypes; depth++)
        {
            if (!_reader.ReadPointer((handle & ~IsDescription) + 2 * pointer, out ulong item) || item == 0)
                break;
            handle = item;
        }
        return handle;
    }

    /// <summary>
    /// Writes a name as ClrMD does, from the left to the right, until there is enough of it. What comes later does not
    /// matter, and so not either that only the beginning is right. False when a part of it has no name.
    /// </summary>
    private bool Write(StringBuilder text, ulong methodTable, Dictionary<ulong, int> known)
    {
        if (text.Length > MaxLength)
            return true;
        if (!_inner.GetTypeInfo(methodTable, out TypeInfo type))
            return false;
        ulong[] arguments = ArgumentsOf(methodTable);
        if (arguments.Length == 0 || Count(methodTable, known, 0) <= MaxTypes)
        {
            string? name = NameOf(type.ModuleAddress, methodTable, type.MetadataToken);
            text.Append(name);
            return name is not null;
        }
        if (type.ComponentSize != 0)
            return Write(text, arguments[0], known);        // an array: its brackets come after the end
        if (NameInMetadata(type.ModuleAddress, type.MetadataToken) is not string definition)
            return false;
        return Write(text, definition, arguments.Length, i => Write(text, arguments[i], known));
    }

    /// <summary>Outer`1+Inner`1 with two arguments is Outer&lt;A&gt;+Inner&lt;B&gt;. False when it does not fit, or when an argument cannot be written.</summary>
    private static bool Write(StringBuilder text, string definition, int arguments, Func<int, bool> writeArgument)
    {
        string[] parts = definition.Split('+');
        int used = 0;
        for (int i = 0; i < parts.Length; i++)
        {
            int tick = parts[i].LastIndexOf('`');
            int count = tick > 0 && int.TryParse(parts[i].AsSpan(tick + 1), out int own) ? own : 0;
            if (i == parts.Length - 1)
                count = arguments - used;                   // a type that was made at run time need not say how many
            if (count < 0 || count > arguments - used)
                return false;
            text.Append(i == 0 ? "" : "+").Append(tick > 0 ? parts[i][..tick] : parts[i]);
            for (int j = 0; j < count; j++)
            {
                text.Append(j == 0 ? "<" : ", ");
                if (!writeArgument(used++))
                    return false;
            }
            text.Append(count == 0 ? "" : ">");
        }
        return true;
    }

    // -------------------------------------------------------- the rest ----

    public bool GetTypeInfo(ulong methodTable, out TypeInfo info) => _inner.GetTypeInfo(methodTable, out info);

    public ulong GetLoaderAllocatorHandle(ulong mt) => _inner.GetLoaderAllocatorHandle(mt);

    public ulong GetAssemblyLoadContextAddress(ulong mt) => _inner.GetAssemblyLoadContextAddress(mt);

    public bool GetObjectArrayInformation(ulong objRef, out ObjectArrayInformation data) => _inner.GetObjectArrayInformation(objRef, out data);

    public IEnumerable<MethodInfo> EnumerateMethodsForType(ulong methodTable) => _inner.EnumerateMethodsForType(methodTable);

    public IEnumerable<FieldInfo> EnumerateFields(TypeInfo type, int baseFieldCount) => _inner.EnumerateFields(type, baseFieldCount);

    public ImmutableArray<ILToNativeMap> GetILMap(ulong ip, in HotColdRegions hotCold) => _inner.GetILMap(ip, hotCold);

    public ulong GetILForModule(ulong address, uint rva) => _inner.GetILForModule(address, rva);

    public ulong GetStaticFieldAddress(in AppDomainInfo appDomain, in ClrModuleInfo module, in TypeInfo typeInfo, in FieldInfo field) =>
        _inner.GetStaticFieldAddress(appDomain, module, typeInfo, field);

    public ulong GetThreadStaticFieldAddress(ulong threadAddress, in ClrModuleInfo module, in TypeInfo typeInfo, in FieldInfo field) =>
        _inner.GetThreadStaticFieldAddress(threadAddress, module, typeInfo, field);

    public IEnumerable<AdditionalRootInfo> EnumerateAdditionalRoots(ulong moduleAddress, ulong[] threadAddresses) =>
        _inner.EnumerateAdditionalRoots(moduleAddress, threadAddresses);

    private static T Get<T>(IServiceProvider services) where T : class =>
        (T?)services.GetService(typeof(T)) ?? throw new NotSupportedException($"this ClrMD has no {typeof(T).Name}");

    /// <summary>What makes List&lt;System.Int32&gt; of List`1[[System.Int32, mscorlib]], and List&lt;T1&gt; of List`1.</summary>
    private static Func<string, string> FindParser() =>
        typeof(ClrRuntime).Assembly.GetType("Microsoft.Diagnostics.Runtime.Implementation.DacNameParser")
            ?.GetMethod("Parse", BindingFlags.Static | BindingFlags.Public)?.CreateDelegate<Func<string, string>>()
        ?? throw new NotSupportedException("this ClrMD has no parser for names");
}
