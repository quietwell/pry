using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The type of a value that is to be read, and how to read it.</summary>
/// <param name="Name">Null when the target does not give it.</param>
/// <param name="Type">Has the fields of a struct; null when it is not needed, or not known.</param>
/// <param name="Arguments">Of a generic type; the ones that the runtime has in <paramref name="Type"/> may be less exact.</param>
internal sealed record Shape(ShapeKind Kind, string? Name, ClrElementType Element, ClrType? Type, string[] Arguments)
{
    /// <summary>Why it is not known how to read it.</summary>
    public string Problem { get; init; } = "";

    /// <summary>What that counts as; null when it only follows from something that was missing before.</summary>
    public Gap? Reason { get; init; }

    /// <summary>The module whose metadata does not say it, if that is the reason.</summary>
    public ulong Module { get; init; }
}

/// <summary>One look at the objects of a runtime: what the four ops about objects share.</summary>
internal sealed class ObjectsLook
{
    private const int UsualChars = 1024, MostChars = 1 << 16;

    private readonly Dictionary<ulong, ObjectsMetadata?> _metadata = new();
    private readonly Dictionary<ulong, ClrType?> _types = new();
    private readonly Dictionary<ClrType, bool> _isWhole = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<(ulong, int), Shape> _shapes = new();
    private readonly Dictionary<string, ClrType?> _closed = new();
    private readonly Dictionary<string, ShapeKind> _kinds = new();
    private readonly ulong _core;

    public ObjectsLook(Session session, JsonElement args)
    {
        Session = session;
        Runtime = session.Runtime(args);
        if (Reader is not RemoteReader)
        {
            // ClrMD keeps what it could not read of a dump, and a later call would not notice that it is missing.
            Runtime.FlushCachedData();
            Runtime = session.Runtime(args);
        }
        Heap = HeapOf(session, Runtime);
        _core = Heap.ObjectType.Module?.Address ?? 0;
        Seen = new ObjectsSeen(Reader, Heap);
        Types = new ObjectsTypes(this);
        MaxChars = Math.Clamp(Args.Number(args, "max_chars", UsualChars), 1, MostChars);
        FirstChar = Math.Max(0, Args.Number(args, "from_char", 0));
        First = Math.Max(0, Args.Number(args, "first", 0));
        Count = Math.Clamp(Args.Number(args, "count", 64), 0, 4096);
    }

    public Session Session { get; }

    public TargetReader Reader => Session.Reader;

    public ClrRuntime Runtime { get; }

    public ClrHeap Heap { get; }

    public ObjectsSeen Seen { get; }

    public ObjectsTypes Types { get; }

    /// <summary>How much of a text is shown, and from where.</summary>
    public int MaxChars { get; set; }

    public int FirstChar { get; set; }

    /// <summary>Which items of an array or a list are shown.</summary>
    public int First { get; }

    public int Count { get; }

    public uint PointerSize => (uint)Reader.PointerSize;

    public bool IsFramework => Runtime.ClrInfo.Flavor == ClrFlavor.Desktop;

    /// <summary>Whether everything that was asked for so far was there. Without that nobody can say that something does not exist.</summary>
    public bool IsWhole => !Reader.Incomplete;

    /// <summary>
    /// Whether nothing at all was missing so far, also of what ClrMD has read only once, like the list of domains: who uses
    /// such a list later sees no refused read. Without that nobody can say that something has no value yet.
    /// </summary>
    public bool IsCertain
    {
        get
        {
            Session.CheckModules(Runtime);
            return !Reader.HasHoles;
        }
    }

    /// <summary>Whether nothing was missing since the reader had this many failures.</summary>
    public bool IsWholeSince(long failures) => Reader.Failures == failures && !Session.IsStopped;

    /// <summary>ClrMD has an empty name for a domain when it cannot read the real one.</summary>
    public static string? NameOf(ClrAppDomain domain) => string.IsNullOrEmpty(domain.Name) ? null : domain.Name;

    // --------------------------------------------------------------- types ----

    public ObjectsMetadata? MetadataOf(ClrModule? module)
    {
        if (module is null)
            return null;
        if (!_metadata.TryGetValue(module.Address, out ObjectsMetadata? found))
            _metadata[module.Address] = found = ObjectsMetadata.Read(Session, module);
        return found;
    }

    /// <summary>The name of a type; null when it has none, or when it could not be read, which is counted then.</summary>
    public string? NameOf(ClrType type) => Session.NameOf(type);

    /// <summary>
    /// Whether a type has type arguments, its own or those of the type around it. The name does not tell: the compiler of C# calls
    /// the class with the lambdas of a program &lt;&gt;c, and that of C++/CLI has a &lt;Module&gt; with all global variables.
    /// </summary>
    public bool IsGeneric(ClrType type)
    {
        const uint HasComponentSize = 0x80000000, GenericsMask = 0x30;
        return Reader.Read(type.MethodTable, out uint flags) ? (flags & HasComponentSize) == 0 && (flags & GenericsMask) != 0 : type.Name?.Contains('<') == true;
    }

    /// <summary>Whether a type is the one of this name in .NET itself; a program can have its own System.DateTime.</summary>
    public bool IsCore(ClrType? type, string name) =>
        type?.Module is ClrModule module && module.Address == _core && type.Name is string own
        && (own == name || (own.StartsWith(name, StringComparison.Ordinal) && own.Length > name.Length && own[name.Length] == '<' && own[^1] == '>'));

    /// <summary>The type of an object by the first field of it; null when it is none.</summary>
    public ClrType? TypeOf(ulong methodTable)
    {
        methodTable &= ~(ulong)(PointerSize - 1);       // the garbage collector's marks
        if (_types.TryGetValue(methodTable, out ClrType? type))
            return type;
        // Types lie outside of the garbage-collected heap, so a pointer into it is certainly none.
        type = !Reader.CanExist(methodTable) || SegmentOf(methodTable) is not null ? null : Whole(Heap.GetTypeByMethodTable(methodTable));
        return _types[methodTable] = type;
    }

    /// <summary>
    /// The type if ClrMD could read all that says what it is. If not, it has the usual answers in those places: a
    /// boxed number would pass for some object, and a struct for one without fields. It does not try twice, so the
    /// verdict of the first time stays.
    /// </summary>
    private ClrType? Whole(ClrType? type)
    {
        if (type is null)
            return null;
        if (!_isWhole.TryGetValue(type, out bool isWhole))
            _isWhole[type] = isWhole = IsWholeNow(type);
        return isWhole ? type : null;
    }

    /// <summary>
    /// The heap of a runtime. ClrMD makes room for as many generations as the debugging DLL gives it, and that is a number from the
    /// target: where it is damaged, there can be billions, or fewer than ClrMD takes for granted. That is a hole like any other.
    /// </summary>
    public static ClrHeap HeapOf(Session session, ClrRuntime runtime)
    {
        long failures = session.Reader.Failures;
        try
        {
            return runtime.Heap;
        }
        catch (Exception e) when (e is not (OpException or InvalidDataException or ClrDiagnosticsException))
        {
            session.Reader.MissUnlessExplained(failures);
            throw;                      // Attempt takes it from here
        }
    }

    /// <summary>
    /// Does all of an answer about objects. The memory of the target can hold anything, and neither ClrMD nor this
    /// program foresees all of it. What then ends in an error is told as damage, and what was found before stays.
    /// </summary>
    public static void Attempt(Session session, Action step)
    {
        try
        {
            session.Attempt(step);
        }
        catch (Exception e) when (e is not (OpException or InvalidDataException or ClrDiagnosticsException or OutOfMemoryException))
        {
            Log.Write("given up, as if the target were damaged", e);
            session.Reader.Miss(Gap.Inconsistent);
        }
    }

    /// <summary>
    /// A refusal as a part of the answer. That there is no such type can only be said when nothing is unknown about the
    /// modules, and that a type lacks a field only when no other module can have one of the same name.
    /// </summary>
    /// <param name="refusal">What the ops say.</param>
    /// <param name="isByName">Whether the way began with the name of a type, and not with an address.</param>
    public object Refuse(ObjectsRefusal refusal, bool isByName = false)
    {
        if (refusal.Kind == "type_not_found")
            Types.CheckNames();
        if (refusal.Kind == "type_not_found" || (isByName && refusal.Kind == "member_not_found"))
            Session.CheckModules(Runtime);
        return refusal.ToAnswer();
    }

    private bool IsWholeNow(ClrType type)
    {
        // ClrMD itself fails when it takes a type apart whose base is damaged.
        bool isWhole = false;
        return Session.AttemptOne(() => isWhole = LooksWhole(type)) && isWhole;
    }

    private bool LooksWhole(ClrType type)
    {
        long failures = Reader.Failures;
        if (NameOf(type) is null)
            return false;                   // counted already, or gone with its assembly: then nothing else is there, too
        bool isKnown = true;
        ClrType last = type;
        for (ClrType? level = type; level is not null && isKnown; level = level.BaseType)
        {
            last = level;
            isKnown = level.Name is not null;
        }
        // A base that could not be read when ClrMD made the type is simply not there: no failure from now on tells of
        // it. Without its base an enum passes for a class.
        isKnown = isKnown && (last.MethodTable == Heap.ObjectType.MethodTable || type.IsFree || type.TypeAttributes.HasFlag(TypeAttributes.Interface) || type.IsPointer
                              || type.ElementType is ClrElementType.Pointer or ClrElementType.FunctionPointer);
        _ = (type.IsValueType, type.IsEnum, type.IsArray, type.IsString, type.IsPrimitive, type.Fields.Length);
        return isKnown && IsWholeSince(failures);
    }

    private ClrSegment? SegmentOf(ulong address) => Heap.Segments.FirstOrDefault(s => address >= s.Start && address < s.End);

    /// <summary>
    /// Whether a type still has parameters without a type, like KeyValuePair&lt;T, Int32&gt;. The runtime makes such
    /// ones for itself; no object has one, and the fields are where they would be if each parameter were a reference.
    /// </summary>
    public bool IsOpen(ClrType type)
    {
        const uint HasVariables = 0x20000000;
        return (FlagsOf(type) & HasVariables) != 0;
    }

    /// <summary>Whether this is the generic type itself, all of whose arguments are parameters.</summary>
    private bool IsDefinition(ClrType type)
    {
        const uint GenericsMask = 0x30;
        return IsOpen(type) && (FlagsOf(type) & GenericsMask) == GenericsMask;
    }

    /// <summary>What the runtime has in the first word of a type; 0 for arrays and strings, where it means something else.</summary>
    private uint FlagsOf(ClrType type)
    {
        const uint HasComponentSize = 0x80000000;
        return Reader.Read(type.MethodTable, out uint flags) && (flags & HasComponentSize) == 0 ? flags : 0;
    }

    /// <summary>The type of a field, instance or static, of a type with these arguments.</summary>
    public Shape ShapeOf(ClrField field, string[]? arguments = null)
    {
        ClrType owner = field.ContainingType;
        if (arguments is not null)
            return Resolve(field, arguments);
        if (_shapes.TryGetValue((owner.MethodTable, field.Token), out Shape? known))
            return known;
        return _shapes[(owner.MethodTable, field.Token)] = Resolve(field, ObjectsNames.ArgumentsOf(NameOf(owner)));
    }

    private Shape Resolve(ClrField field, string[] arguments)
    {
        Shape shape = Decode(field, arguments);
        if (shape.Kind == ShapeKind.Unknown)
        {
            // Which of them has misled this look is not known: the type of a field can be from any module.
            foreach (ObjectsMetadata? read in _metadata.Values)
                read?.Doubt();
        }
        return shape;
    }

    private Shape Decode(ClrField field, string[] arguments)
    {
        ClrModule? module = field.ContainingType.Module;
        Signature? signature = MetadataOf(module)?.TypeOf(field.Token, arguments);
        if (signature is null)
        {
            // Only a module that was made at run time has no metadata; there is no better source then.
            if (module?.IsDynamic != true)
                return Unknown(null, "the metadata that says what it is could not be read", Gap.Metadata, module?.Address ?? 0);
            return field.Type is { MethodTable: not 0 } type && field.Size > 0 ? ShapeOf(type)
                : Unknown(null, "the runtime does not say what it is", Gap.Unsupported);
        }
        switch (signature.Kind)
        {
            case ShapeKind.Primitive or ShapeKind.Reference or ShapeKind.Pointer:
                return new Shape(signature.Kind, signature.Name, signature.Element, null, signature.Arguments);
            case ShapeKind.Struct:
                return StructShape(field.Type, signature.Name, signature.Arguments);
            default:
                return signature.IsArgument ? ShapeOf(signature.Name, field.Type) : Unknown(signature.Name, "values of this type are not read", Gap.Unsupported);
        }
    }

    /// <summary>A type of which only the name is sure; <paramref name="type"/> is what ClrMD takes it for.</summary>
    private Shape ShapeOf(string name, ClrType? type)
    {
        string[] arguments = ObjectsNames.ArgumentsOf(name);
        return KindOf(name) switch
        {
            ShapeKind.Reference => new Shape(ShapeKind.Reference, name, ClrElementType.Class, null, arguments),
            ShapeKind.Pointer => new Shape(ShapeKind.Pointer, name, ClrElementType.Pointer, null, arguments),
            ShapeKind.Primitive => new Shape(ShapeKind.Primitive, name, ObjectsNames.Primitives[name], null, arguments),
            ShapeKind.Struct => StructShape(type, name, arguments),
            _ => Unknown(name, "it could not be told whether it is a class or a struct", IsWhole ? Gap.Unsupported : null),
        };
    }

    /// <summary>What a type is, by its name and the metadata of the module that has it.</summary>
    public ShapeKind KindOf(string name)
    {
        bool isOwn = name.Length > 1 && name[^2] == '\\';      // the last character belongs to the name of the type
        if (name == ObjectsNames.Canon || (name.EndsWith(']') && !isOwn))
            return ShapeKind.Reference;
        if ((name.EndsWith('*') || name.EndsWith('&')) && !isOwn)
            return ShapeKind.Pointer;
        if (_kinds.TryGetValue(name, out ShapeKind known))
            return known;
        ShapeKind[] found = Types.Find(new HashSet<string> { ObjectsNames.OpenKey(ObjectsNames.Key(name)) }).Select(KindOf).Distinct().ToArray();
        return _kinds[name] = found.Length == 1 ? found[0] : ShapeKind.Unknown;
    }

    private ShapeKind KindOf(NamedType type)
    {
        string? kind = MetadataOf(type.Module) is ObjectsMetadata metadata ? metadata.ValueKind(type.Token)
            : type.Type is null ? null : type.Type.IsValueType ? "struct" : "";
        return kind switch
        {
            null => ShapeKind.Unknown,
            "" => ShapeKind.Reference,
            "struct" when type.Module.Address == _core && ObjectsNames.Primitives.ContainsKey(type.Name) => ShapeKind.Primitive,
            _ => ShapeKind.Struct,
        };
    }

    /// <summary>Whether the runtime's name of a type means this one.</summary>
    public bool AreEqual(string? runtimes, string? name) => ObjectsNames.AreEqual(runtimes, name, n => KindOf(n) == ShapeKind.Reference);

    private Shape StructShape(ClrType? type, string name, string[] arguments)
    {
        // For a type with parameters ClrMD may give the generic type itself, or one with other arguments.
        if (type is { MethodTable: not 0, IsValueType: true } && type.Name is not null)
        {
            if (IsOpen(type) ? IsDefinition(type) && ObjectsNames.OpenKey(ObjectsNames.Key(name)) == KeyOf(type)
                               && arguments.All(a => KindOf(a) == ShapeKind.Reference)
                : AreEqual(type.Name, name))
                return ShapeOf(type) with { Name = name, Arguments = arguments };
        }
        if (!_closed.TryGetValue(name, out ClrType? closed))
            _closed[name] = closed = Types.FindLayout(name);
        return closed is not null ? ShapeOf(closed) with { Name = name, Arguments = arguments }
            : !IsWhole ? Unknown(name, "what is known of its type could not be read")
            : Unknown(name, "where its fields are depends on the type arguments, and no such type was found in the runtime"
                + (IsFramework ? "; .NET Framework may have it in a native image, made in advance, and those are not searched" : ""), Gap.Unsupported);
    }

    /// <summary>The name of a generic type itself as the metadata has it; ClrMD names its parameters in its own way.</summary>
    private string? KeyOf(ClrType open) => MetadataOf(open.Module)?.NameOf(open.MetadataToken)?.Replace('+', '.');

    /// <summary>For the contents of a boxed value or the items of an array: the runtime knows these types exactly.</summary>
    public Shape ShapeOf(ClrType? type)
    {
        string? name = type is null ? null : NameOf(type);
        if (type is null || name is null)
            return Unknown(null, "its type could not be read");
        if (Whole(type) is null)            // even whether it is a struct cannot be told then
            return Unknown(name, "what is known of its type could not be read");
        string[] arguments = ObjectsNames.ArgumentsOf(name);
        // These two are classes: what is declared as one of them is a reference to a boxed value.
        if (IsCore(type, "System.Enum") || IsCore(type, "System.ValueType"))
            return new Shape(ShapeKind.Reference, name, ClrElementType.Class, null, arguments);
        if (type.IsEnum)
            return new Shape(ShapeKind.Struct, name, ClrElementType.Struct, type, arguments);
        if (type.IsPointer || type.ElementType is ClrElementType.Pointer or ClrElementType.FunctionPointer)
            return new Shape(ShapeKind.Pointer, name, ClrElementType.Pointer, null, arguments);
        if (type.IsPrimitive && ObjectsValues.SizeOf(type.ElementType, PointerSize) != 0)
            return new Shape(ShapeKind.Primitive, name, type.ElementType, null, arguments);
        if (type.IsValueType)
            return new Shape(ShapeKind.Struct, name, ClrElementType.Struct, type, arguments);
        return new Shape(ShapeKind.Reference, name, type.ElementType, null, arguments);
    }

    private static Shape Unknown(string? name, string problem, Gap? reason = null, ulong module = 0) =>
        new(ShapeKind.Unknown, name, ClrElementType.Unknown, null, []) { Problem = problem, Reason = reason, Module = module };

    // ------------------------------------------------------------- objects ----

    /// <summary>Why the object with this first field has no type, although nothing is missing; null for all others.</summary>
    public string? WhyNameless(ulong methodTable)
    {
        methodTable &= ~(ulong)(PointerSize - 1);
        if (!Reader.CanExist(methodTable) || SegmentOf(methodTable) is not null || Heap.GetTypeByMethodTable(methodTable) is not ClrType type)
            return null;
        return Session.WhyNameless(type) switch
        {
            "unloaded" => "its type is gone: the application domain of its assembly was unloaded, and only the object is left",
            "dynamic" => "Microsoft's debugging DLL has no name for its type: so it is with objects that .NET makes for itself at run time, "
                + "and with arrays of function pointers",
            _ => null,
        };
    }

    public ulong SizeOf(ulong address, ClrType type)
    {
        ulong size = (uint)type.StaticSize;
        if (type.ComponentSize != 0)
        {
            Reader.Read(address + PointerSize, out uint length);
            size += (uint)type.ComponentSize * (type.IsString ? length + 1UL : length);
        }
        return Math.Max(size, 3 * PointerSize);
    }

    /// <summary>
    /// The type of the object at an address that somebody gave. An address from an earlier answer may lead
    /// anywhere by now, so everything that must be true of an object is looked at. Null with the reason.
    /// </summary>
    public ClrType? ObjectAt(ulong address, out string why)
    {
        why = "";
        if (!Reader.CanExist(address) || address % PointerSize != 0)
        {
            why = "no object can be at this address";
            return null;
        }
        Session.CheckCount(Heap.Segments.Length, int.MaxValue);
        if (SegmentOf(address) is not ClrSegment segment)
        {
            why = "it is outside of the garbage-collected heap as it is now";
            return null;
        }
        foreach (MemoryRange unused in Heap.EnumerateAllocationContexts())
        {
            if (address >= unused.Start && address < unused.End)
            {
                why = "this part of the heap is free";
                return null;
            }
        }
        if (!Seen.ReadPointer(address, out ulong methodTable))
        {
            why = "it could not be read";
            return null;
        }
        // The garbage collector marks objects in the low bits, but only while it runs.
        if (methodTable % PointerSize != 0 || TypeOf(methodTable) is not ClrType type || IsOpen(type))
        {
            if (methodTable % PointerSize == 0 && WhyNameless(methodTable) is string reason)
                throw new ObjectsRefusal("not_supported", $"the object at {Text.Hex(address)} cannot be shown: {reason}");
            why = "no object starts there";
            return null;
        }
        if (type.IsFree)
        {
            why = "this part of the heap is free: what was there is gone, or has moved";
            return null;
        }
        bool isLarge = segment.Kind is GCSegmentKind.Large or GCSegmentKind.Pinned;
        ulong unit = isLarge ? 8 : PointerSize, size = SizeOf(address, type);
        ulong next = (address + size + unit - 1) & ~(unit - 1);
        if (size > segment.End - address || !IsBorder(segment, next))
        {
            why = $"it looks like {(NameOf(type) is string name ? Text.Quote(name) : "an object")}, but no other object follows where that would end";
            return null;
        }
        return type;
    }

    /// <summary>Whether an object can end here: another follows, or free room, or nothing any more.</summary>
    private bool IsBorder(ClrSegment segment, ulong at) => at >= segment.End
        || Heap.EnumerateAllocationContexts().Any(c => c.Start == at)
        || (Reader.ReadPointer(at, out ulong methodTable) && IsType(methodTable & ~(ulong)(PointerSize - 1)));

    /// <summary>Whether there is a type at all, also one that has no name or whose base cannot be read.</summary>
    private bool IsType(ulong methodTable) =>
        Reader.CanExist(methodTable) && SegmentOf(methodTable) is null && Heap.GetTypeByMethodTable(methodTable) is not null;

    // ---------------------------------------------------------- the answer ----

    /// <summary>What every answer has besides its rows.</summary>
    public string? Token => Seen.Keep(Session);
}
