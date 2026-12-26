using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>Reads static fields. Each application domain has its own, and those marked [ThreadStatic] each thread.</summary>
internal sealed class ObjectsStatics(ObjectsLook look, ObjectsValues values)
{
    private const string NotUsedYet = "the runtime has made no room for it: the program has not used this type yet, so it has no value";
    private const string NotBegun = "the static constructor of the type has not ended, and all of its static fields are still empty: the program has "
        + "not used the type yet, or the constructor may have only just begun";
    private const string Running = "the static constructor of the type has begun and has not ended: it still runs, or waits for something";
    private const string Failed = "the static constructor of the type threw, so the program gets a TypeInitializationException whenever it uses it; "
        + "this is what the constructor has left";

    private readonly Dictionary<(ulong Type, ulong Domain), bool?> _hasBegun = [];
    private readonly Dictionary<ulong, bool> _isPlain = [];     // the types that have no static constructor

    /// <summary>Where a field is; 0 when there is no room for it.</summary>
    private readonly record struct Place(ulong Address, StaticsState State);

    /// <summary>A static field, by its name or that of its auto-property, of a type or one of its base classes.</summary>
    public ClrField? Find(ClrType type, string name, out bool isProperty)
    {
        isProperty = false;
        for (ClrType? level = type; level is not null; level = level.BaseType)
        {
            IEnumerable<ClrField> own = level.StaticFields.Concat<ClrField>(level.ThreadStaticFields);
            ClrField? field = own.FirstOrDefault(f => f.Name == name);
            if (field is null && (field = own.FirstOrDefault(f => ObjectsValues.PropertyOf(f.Name) == name)) is not null)
                isProperty = true;
            if (field is not null)
                return field;
        }
        return null;
    }

    /// <summary>The value in each domain that has one; a single row that says so when none has.</summary>
    public List<(ClrAppDomain Domain, Found Value)> Read(ClrStaticField field)
    {
        var found = new List<(ClrAppDomain, Found)>();
        var places = new HashSet<ulong>();
        Shape shape = look.ShapeOf(field);
        ClrAppDomain own = field.ContainingType.Module.AppDomain;
        if (look.Session.IsStopped)
            return [(own, Fail(field, "the call ended before it was read"))];
        foreach (ClrAppDomain domain in look.Runtime.AppDomains.OrderBy(d => d.Address != own.Address))
        {
            Place place = PlaceOf(field, shape, domain, out Found? problem);
            if (problem is not null)
                return [(domain, problem)];
            if (place.Address != 0 && places.Add(place.Address))
                found.Add((domain, ReadIn(field, shape, place, domain)));
        }
        return found.Count != 0 ? found
            : [(own, new Found { Kind = Found.Uninitialized, Type = shape.Name, Note = NotUsedYet })];
    }

    private Found ReadIn(ClrStaticField field, Shape shape, Place place, ClrAppDomain domain)
    {
        if (place.State != StaticsState.NotEnded)
            return Mark(ReadPlace(field, place.Address, shape), place.State);
        long failures = look.Reader.Failures;
        return HasBegun(field.ContainingType, domain) switch
        {
            true => Mark(ReadPlace(field, place.Address, shape), place.State),
            false => new Found { Kind = Found.Uninitialized, Type = shape.Name, Note = NotBegun },
            null => Fail(field, "whether its static constructor has begun could not be read", since: failures),
        };
    }

    /// <summary>
    /// Says of a value that the static constructor has not ended well. A program that hangs in one, or fails in one,
    /// is a usual reason to look at it from outside.
    /// </summary>
    private static Found Mark(Found value, StaticsState state)
    {
        if (state == StaticsState.Ready)
            return value;
        string why = state == StaticsState.Threw ? Failed : Running;
        value.Note = value.Note is null ? why : $"{value.Note}; {why}";
        return value.With("static_constructor", state == StaticsState.Threw ? "threw" : "not_ended");
    }

    /// <summary>
    /// Whether anything is in the static fields of a type whose constructor has not ended. The runtime itself does
    /// not tell whether it has begun. Null when that could not be read.
    /// </summary>
    private bool? HasBegun(ClrType type, ClrAppDomain domain)
    {
        if (_hasBegun.TryGetValue((type.MethodTable, domain.Address), out bool? known))
            return known;
        bool? hasBegun = false;
        foreach (ClrStaticField field in type.StaticFields)
        {
            Shape shape = look.ShapeOf(field);
            if ((field.Attributes & FieldAttributes.HasFieldRVA) != 0)
                continue;
            Place place = PlaceOf(field, shape, domain, out Found? problem);
            hasBegun = problem is not null || look.Session.IsStopped ? null : place.Address == 0 ? false : IsFilled(field, shape, place.Address);
            if (hasBegun != false)
                break;
        }
        return _hasBegun[(type.MethodTable, domain.Address)] = hasBegun;
    }

    /// <summary>Whether a field has anything but zeros. Null when that could not be read.</summary>
    private bool? IsFilled(ClrField field, Shape shape, ulong place)
    {
        if (!IsBoxed(field, shape))
        {
            byte[] value = new byte[shape.Kind == ShapeKind.Primitive ? ObjectsValues.SizeOf(shape.Element, look.PointerSize)
                : field.IsPrimitive && ObjectsValues.SizeOf(field.ElementType, look.PointerSize) is > 0 and int size ? size : (int)look.PointerSize];
            return look.Seen.Read(place, value) ? value.AsSpan().ContainsAnyExcept((byte)0) : null;
        }
        if (!look.Seen.ReadPointer(place, out ulong box))
            return null;
        if (box == 0)
            return false;
        if (!look.Seen.ReadPointer(box, out ulong methodTable) || look.TypeOf(methodTable) is not ClrType type)
            return null;
        byte[] inside = new byte[Math.Clamp(type.StaticSize - 2 * (int)look.PointerSize, 1, 4096)];
        return look.Seen.Read(box + look.PointerSize, inside) ? inside.AsSpan().ContainsAnyExcept((byte)0) : null;
    }

    /// <summary>
    /// The value in each thread that has one. Without a thread: why that is not known. A thread has a value of its own
    /// in each application domain where it has been; the domain is that of the value.
    /// </summary>
    public List<(ClrThread? Thread, ClrAppDomain? Domain, Found Value)> Read(ClrThreadStaticField field)
    {
        var found = new List<(ClrThread?, ClrAppDomain?, Found)>();
        var threads = new List<ClrThread>();
        ClrAppDomain? own = field.ContainingType.Module.AppDomain;
        Shape shape = look.ShapeOf(field);
        long failures = look.Reader.Failures;
        if (look.IsFramework && field.ContainingType.Name?.Contains('<') == true)
        {
            // ClrMD says that no thread has it, whether that is so or not.
            found.Add((null, own, Fail(field, "where .NET Framework keeps the thread's own fields of a generic type is not known here", Gap.Unsupported)));
            return found;
        }
        ClrType type = field.ContainingType;
        using var dac = new ObjectsDac(look.Runtime, look.Reader);
        if (!dac.KnowsAll && !look.IsFramework && type.Name?.Contains('<') == true || !dac.KnowsAll && type.Module.IsDynamic)
        {
            found.Add((null, own, Fail(field, NotKnownHere, Gap.Unsupported)));
            return found;
        }
        StaticsState state = StaticsState.Ready;
        if (own is not null)
        {
            if (dac.OfType(type, own) is not StaticsPlace ofType)
            {
                found.Add((null, own, Fail(field, "where it is could not be read", since: failures)));
                return found;
            }
            state = StateOf(type, ofType.State);
        }
        bool isFilled = state != StaticsState.NotEnded || (own is not null && HasBegun(type, own) != false), isUnknown = false;
        foreach (ClrThread thread in look.Session.ThreadsOf(look.Runtime))
        {
            if (look.Session.IsStopped)
                break;
            // The runtime can take some time to notice that a thread has ended, and its values with it.
            if (!thread.IsAlive || look.Reader.HasEnded(thread.OSThreadId))
                continue;
            threads.Add(thread);
            if (dac.OfThread(type, thread, state) is not StaticsPlace places)
            {
                isUnknown = true;
                continue;
            }
            ulong start = IsReference(field, shape) ? places.Objects : places.Numbers;
            if (start == 0)
                continue;
            ulong place = start + (uint)field.Offset;
            isFilled = isFilled || IsFilled(field, shape, place) != false;
            found.Add((thread, look.IsFramework ? thread.CurrentAppDomain : own, Mark(ReadPlace(field, place, shape), state)));
        }
        if (!isFilled)
            found.Clear();
        if (isUnknown && look.IsWholeSince(failures))
        {
            found.Add((null, own, Fail(field, type.IsCollectible
                ? "its assembly can be unloaded, and Microsoft's debugging DLL does not tell where the threads keep the fields of such a one"
                : "Microsoft's debugging DLL does not tell where the threads keep it", Gap.Unsupported)));
            return found;
        }
        if (found.Count == 0 && !look.IsWholeSince(failures) && own is not null)
            throw new ObjectsRefusal("read_failed", $"which threads have a value for {Text.Quote(field.Name)} could not be read");
        // Microsoft's debugging DLL for .NET Framework fails for every thread when no field like this in the whole
        // module holds an object, and ClrMD turns that into "has none". A field with an object shows that it is not so.
        bool hasObject = type.ThreadStaticFields.Any(f => IsReference(f, look.ShapeOf(f)));
        if (found.Count == 0 && look.IsFramework && !hasObject)
        {
            found.Add((null, own, Fail(field, "Microsoft's debugging DLL for .NET Framework does not tell where the threads keep it, "
                + "or no thread has used it yet", Gap.Unsupported)));
            return found;
        }
        foreach (ClrAppDomain home in HomesOf(field.ContainingType.Module))
        {
            int elsewhere = threads.Count(t => t.CurrentAppDomain?.Address != home.Address);
            if (elsewhere != 0 && !look.Session.IsStopped)
            {
                found.Add((null, home, Fail(field, $"{elsewhere} thread(s) run in another application domain now, and may have a value in this "
                    + "one, too: Microsoft's debugging DLL for .NET Framework tells only what a thread has in the domain where it is", Gap.Unsupported)));
            }
        }
        if (found.Count == 0 && !look.Session.IsStopped)
        {
            found.Add((null, own, new Found { Kind = Found.Uninitialized, Type = shape.Name,
                Note = state == StaticsState.NotEnded ? NotBegun : "each thread has its own value, and none has used the type so far" }));
        }
        return found;
    }

    /// <summary>The application domains that have loaded a module, if a thread can have been in more than one at all.</summary>
    private ClrAppDomain[] HomesOf(ClrModule module)
    {
        if (!look.IsFramework || look.Runtime.AppDomains.Length < 2)
            return [];
        ClrAppDomain[] domains = look.Runtime.AppDomains.Where(d => look.Session.IsUnloaded(d) != true).ToArray();
        return domains.Length < 2 ? [] : domains.Where(d => d.Modules.Any(m => m.Address == module.Address)).ToArray();
    }

    private const string NotKnownHere = "where this version of .NET keeps the static fields of a type that is generic, or was made at run time, is not known here";

    /// <summary>
    /// Whether a field is kept among the references. ClrMD's own idea of that is wrong for System.Enum, which it takes
    /// for a number, and for a function pointer. A struct is there as well, in an object of its own; an enum is a number.
    /// </summary>
    private static bool IsReference(ClrField field, Shape shape) => shape.Kind switch
    {
        ShapeKind.Reference => true,
        ShapeKind.Primitive or ShapeKind.Pointer => false,
        ShapeKind.Struct => shape.Type?.IsEnum != true,
        _ => !field.IsPrimitive,
    };

    private static bool IsBoxed(ClrField field, Shape shape) => shape.Kind == ShapeKind.Struct && IsReference(field, shape);

    /// <summary>Where a static field is in a domain, if it has a place there.</summary>
    private Place PlaceOf(ClrStaticField field, Shape shape, ClrAppDomain domain, out Found? problem)
    {
        problem = null;
        long failures = look.Reader.Failures;
        if ((field.Attributes & FieldAttributes.HasFieldRVA) != 0)
        {
            problem = Fail(field, "it is data inside of the module's file, and no value that a program changes", Gap.Unsupported);
            return default;
        }
        ClrType type = field.ContainingType;
        using var dac = new ObjectsDac(look.Runtime, look.Reader);
        if (!dac.KnowsAll && look.IsFramework && !type.Module.IsDynamic && type.Name?.Contains('<') == true)
        {
            ulong place = new ObjectsFrameworkStatics(look).PlaceOf(field, domain, dac, out StaticsState state, out problem);
            return new Place(place, StateOf(type, state));
        }
        if (!dac.KnowsAll && (type.Module.IsDynamic || type.Name?.Contains('<') == true))
        {
            problem = Fail(field, NotKnownHere, Gap.Unsupported);
            return default;
        }
        if (dac.OfType(type, domain) is not StaticsPlace places)
        {
            problem = Fail(field, "where it is could not be read", since: failures);
            return default;
        }
        ulong start = IsReference(field, shape) ? places.Objects : places.Numbers;
        if (start == 0 && !look.IsWholeSince(failures))
        {
            problem = Fail(field, "where it is could not be read", since: failures);        // and not: there is no room
            return default;
        }
        return new Place(start == 0 ? 0 : start + (uint)field.Offset, StateOf(type, places.State));
    }

    /// <summary>
    /// What the state means for this type. .NET Framework does not always write down that one without a static
    /// constructor is ready, and there is nothing to wait for then: zeros are its values.
    /// </summary>
    private StaticsState StateOf(ClrType type, StaticsState state)
    {
        if (state != StaticsState.NotEnded)
            return state;
        if (!_isPlain.TryGetValue(type.MethodTable, out bool isPlain))
            _isPlain[type.MethodTable] = isPlain = look.MetadataOf(type.Module)?.HasStaticConstructor(type.MetadataToken) == false;
        return isPlain ? StaticsState.Ready : state;
    }

    private Found ReadPlace(ClrField field, ulong place, Shape shape)
    {
        long failures = look.Reader.Failures;
        if (!IsBoxed(field, shape))
        {
            // Such a place never moves, so a number that has changed there is a newer value and nothing else.
            look.Seen.IsFixed = true;
            Found found = values.Read(place, shape);
            look.Seen.IsFixed = false;
            return found;
        }
        // A struct lies in an object of its own, which also says what type it is.
        if (!look.Seen.ReadPointer(place, out ulong box))
            return Fail(field, "its memory could not be read", since: failures);
        if (box == 0)
            return new Found { Kind = Found.Uninitialized, Type = shape.Name, Note = NotUsedYet };
        if (!look.Seen.ReadPointer(box, out ulong methodTable) || look.TypeOf(methodTable) is not { IsValueType: true } type)
            return Fail(field, $"there is no struct at {Text.Hex(box)}", since: failures);
        Shape exact = look.ShapeOf(type);
        if (shape.Name is not null && !look.AreEqual(exact.Name, shape.Name))
            return Fail(field, $"there is a {Text.Quote(exact.Name)} at {Text.Hex(box)}", since: failures);
        return values.Read(box + look.PointerSize, exact with { Name = shape.Name ?? exact.Name, Arguments = ObjectsNames.ArgumentsOf(shape.Name ?? exact.Name) });
    }

    /// <param name="since">The failures of the reader before this was tried: a refused read is counted already.</param>
    private Found Fail(ClrField field, string why, Gap gap = Gap.Inconsistent, long since = -1)
    {
        if (since < 0)
            look.Reader.Miss(gap);
        else
            look.Reader.MissUnlessExplained(since);
        return ObjectsValues.Missing(look.ShapeOf(field).Name, why);
    }
}
