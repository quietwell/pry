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
        ClrAppDomain own = field.ContainingType.Module.AppDomain;
        if (look.Session.IsStopped)
            return [(own, Fail(field, "the call ended before it was read"))];
        foreach (ClrAppDomain domain in look.Runtime.AppDomains.OrderBy(d => d.Address != own.Address))
        {
            ulong place = PlaceOf(field, domain, out Found? problem);
            if (problem is not null)
                return [(domain, problem)];
            if (place != 0 && places.Add(place))
                found.Add((domain, ReadAt(field, place)));
        }
        return found.Count != 0 ? found
            : [(own, new Found { Kind = Found.Uninitialized, Type = look.ShapeOf(field).Name, Note = NotUsedYet })];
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
        foreach (ClrThread thread in look.Session.ThreadsOf(look.Runtime))
        {
            if (look.Session.IsStopped)
                break;
            // The runtime can take some time to notice that a thread has ended, and its values with it.
            if (!thread.IsAlive || look.Reader.HasEnded(thread.OSThreadId))
                continue;
            threads.Add(thread);
            if (!field.IsInitialized(thread))
                continue;
            ulong place = field.GetAddress(thread);
            if (place != 0)
                found.Add((thread, look.IsFramework ? thread.CurrentAppDomain : own, ReadPlace(field, place, shape)));
        }
        if (found.Count == 0 && !look.IsWholeSince(failures) && own is not null)
            throw new ObjectsRefusal("read_failed", $"which threads have a value for {Text.Quote(field.Name)} could not be read");
        // Microsoft's debugging DLL for .NET Framework fails for every thread when no field like this in the whole
        // module holds an object, and ClrMD turns that into "has none". A field with an object shows that it is not so.
        bool hasObject = field.ContainingType.ThreadStaticFields.Any(f => f.ElementType is ClrElementType.Object
            or ClrElementType.Class or ClrElementType.String or ClrElementType.SZArray or ClrElementType.Array or ClrElementType.Struct);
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

    /// <summary>Where a static field is in a domain; 0 when it has no place there.</summary>
    private ulong PlaceOf(ClrStaticField field, ClrAppDomain domain, out Found? problem)
    {
        problem = null;
        long failures = look.Reader.Failures;
        if ((field.Attributes & FieldAttributes.HasFieldRVA) != 0)
        {
            problem = Fail(field, "it is data inside of the module's file, and no value that a program changes", Gap.Unsupported);
            return 0;
        }
        bool isReady = field.IsInitialized(domain);
        ulong place = isReady ? field.GetAddress(domain) : 0;
        if (place == 0 && !look.IsWholeSince(failures))
            problem = Fail(field, "where it is could not be read", since: failures);
        else if (place == 0 && look.IsFramework && field.ContainingType.Name?.Contains('<') == true)
            place = new ObjectsFrameworkStatics(look).PlaceOf(field, domain, out problem);
        return place;
    }

    private Found ReadAt(ClrStaticField field, ulong place) => ReadPlace(field, place, look.ShapeOf(field));

    private Found ReadPlace(ClrField field, ulong place, Shape shape)
    {
        long failures = look.Reader.Failures;
        if (field.ElementType != ClrElementType.Struct || shape.Kind is ShapeKind.Reference or ShapeKind.Pointer or ShapeKind.Primitive)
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
