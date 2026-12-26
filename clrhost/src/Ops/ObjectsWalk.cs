using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>Follows a path through the objects of the target, from a static field or an object to a value.</summary>
internal sealed class ObjectsWalk(ObjectsLook look, ObjectsValues values)
{
    private const int MaxNamed = 100, MaxNameLength = 200, MaxWay = 64, MaxEntries = 4_000_000;

    private readonly ObjectsStatics _statics = new(look, values);
    private ObjectsPath _path = null!;
    private int _step;
    private int _classes;               // how many steps up to a base class were just made

    /// <summary>What somebody has to know who only sees the result.</summary>
    public List<string> Notes { get; } = [];

    /// <summary>What <see cref="Follow(ObjectsPath, Found)"/> gives when something on the way is null and it is quiet.</summary>
    public static Found Nothing { get; } = new() { Kind = "nothing" };

    /// <summary>Whether many objects are tried, for which a null on the way is no error, and nothing has to be told.</summary>
    public bool IsQuiet { get; init; }

    /// <summary>
    /// Whether the last path has gone to another object. Until then every object of the same type has the same fields;
    /// after that it depends on what is there.
    /// </summary>
    public bool HasLeft { get; private set; }

    /// <summary>
    /// When it is quiet: the steps of the last path at which a base class has another field of the same name. With each the
    /// classes to pass over to get there, the class whose field was taken, and a path that leads to the other one.
    /// </summary>
    public List<(int Step, int Classes, ClrType Taken, string Other)> Hidden { get; } = [];

    /// <summary>The objects on the way.</summary>
    public List<Row> Way { get; } = [];

    /// <summary>The value at the end; ObjectsRefusal when a step cannot be done.</summary>
    public Found Follow(ObjectsPath path)
    {
        _path = path;
        Found start;
        if (path.Address != 0)
        {
            _step = 0;
            start = look.ObjectAt(path.Address, out string why) is ClrType type ? values.ReadObject(path.Address, type)
                : throw new ObjectsRefusal("invalid_address", $"there is no object at {Text.Hex(path.Address)}: {why}",
                    "the garbage collector moves objects, so an address from an earlier answer may be out of date. "
                    + "Find the object again with find_objects, or start at a static field");
        }
        else
        {
            start = FollowType();
        }
        return FollowSteps(start);
    }

    /// <summary>The same from an object that is known already.</summary>
    public Found Follow(ObjectsPath path, Found start)
    {
        _path = path;
        _step = 0;
        return FollowSteps(start);
    }

    private Found FollowSteps(Found found)
    {
        _classes = 0;
        HasLeft = false;
        Hidden.Clear();
        while (_step < _path.Steps.Count && _path.Steps[_step].Kind != StepKind.All)
        {
            if (IsQuiet && found.Kind == Found.Null)
                return Nothing;
            Pass(found);
            Step step = _path.Steps[_step];
            HasLeft |= found.Declared is not null;
            found = Take(found, step);
            _step++;
        }
        return found;
    }

    /// <summary>Whether the last step asks for all items.</summary>
    public bool WantsAll => _path.Steps.Count != 0 && _path.Steps[^1].Kind == StepKind.All;

    private bool IsLast => _step == _path.Steps.Count - 1;

    private void Pass(Found found)
    {
        if (found.Address != 0 && !IsQuiet && Way.Count < MaxWay)
            Way.Add(new Row().Text("path", _path.UpTo(_step)).Text("type", found.Type).Address("address", found.Address));
        if (found.IsMissing)
            throw new ObjectsRefusal("read_failed", $"{Here} is not known: {found.Note}");
        if (found.Kind == Found.Null)
            throw Refuse("not_found", $"{Here} is null, so there is nothing to take {Text.Quote(_path.Steps[_step].Text)} of");
    }

    private string Here => _step == 0 && _path.Address == 0 ? "the object" : Text.Quote(_path.UpTo(_step));

    /// <summary>Names the step that failed.</summary>
    private ObjectsRefusal Refuse(string kind, string why, string hint = "") =>
        new ObjectsRefusal(kind, $"the step {Text.Quote(StepText)} fails: {why}", hint).With("step", StepText).With("reached", Text.Cut(_path.UpTo(_step)));

    private string StepText => Text.Cut(_path.Steps[Math.Min(_step, _path.Steps.Count - 1)].Text);

    // --------------------------------------------------------------- start ----

    /// <summary>Finds out which steps are the name of a type, and reads the static field that comes next.</summary>
    private Found FollowType()
    {
        List<Step> steps = _path.Steps;
        int names = steps.TakeWhile(s => s.Kind == StepKind.Name).Count();
        var keys = new Dictionary<string, (string Key, int Steps)>();
        string name = "";
        for (int i = 1; i <= names; i++)
        {
            name = i == 1 ? steps[0].Name : $"{name}.{steps[i - 1].Name}";
            string key = ObjectsNames.Key(name);
            keys.TryAdd(ObjectsNames.OpenKey(key), (key, i));
        }
        ObjectsTypes finder = look.Types;
        List<NamedType> types = finder.Find(keys.Keys.ToHashSet(), _path.Module);
        if (types.Count == 0)
        {
            foreach ((string key, _) in keys.Values.OrderByDescending(k => k.Steps))
            {
                if (finder.FindGeneric(key, _path.Module) is [NamedType generic, ..])
                    throw NeedsArguments(finder, generic);
            }
            if (_path.UnknownModule.Length != 0)
                throw finder.NoPlace(_path.UnknownModule);
            string[] similar = names < 2 ? [] : keys.Values.Skip(1).Take(names - 1).Append(keys.Values.First())
                .OrderByDescending(k => k.Steps).SelectMany(k => finder.Similar(k.Key)).Distinct().Take(8).ToArray();
            throw new ObjectsRefusal("type_not_found", $"no type begins the path {Text.Quote(_path.UpTo(names))}"
                    + (_path.Module.Length != 0 ? $" in {Text.Quote(_path.Module)}" : ""),
                    ObjectsTypes.Advice(_path.UpTo(names), "", "a path begins with the full name of a type, namespace included, and then one of its static fields"))
                .With("similar", similar);
        }

        var hits = new List<(NamedType Type, ClrType Closed, ClrField Field, int Steps, bool IsProperty)>();
        var misses = new List<ObjectsRefusal>();
        foreach (NamedType type in types)
        {
            (string key, int used) = keys[ObjectsNames.OpenKey(type.Type is null || !type.Module.IsDynamic
                ? type.Name.Replace('+', '.').Replace(" ", "", StringComparison.Ordinal) : ObjectsNames.Key(type.Name))];
            _step = used;
            try
            {
                foreach (ClrType closed in Close(finder, type, key))
                {
                    if (used >= steps.Count || steps[used].Kind is not (StepKind.Name or StepKind.Quoted))
                        throw NoStatic(closed, used < steps.Count ? null : "", type);
                    if (_statics.Find(closed, steps[used].Name, out bool isProperty) is not ClrField field)
                        throw NoStatic(closed, steps[used].Name, type);
                    hits.Add((type, closed, field, used, isProperty));
                }
            }
            catch (ObjectsRefusal miss)
            {
                misses.Add(miss);
            }
        }
        if (hits.Count == 0)
            throw Best(misses);

        bool hasSeenAll = look.IsWhole;
        var found = new List<(ClrModule Module, ClrAppDomain Domain, Found Value, int Steps, ClrField Field, bool IsProperty)>();
        foreach (var hit in hits)
        {
            _step = hit.Steps;
            if (hit.Field is not ClrStaticField field)
            {
                throw Refuse("not_supported", $"{Text.Quote(hit.Field.Name)} has a value of its own in each thread",
                    "statics lists them all; go on from the address of one of them");
            }
            if (IsLastAfterStart(hit.Steps))
                WantLast?.Invoke();
            foreach ((ClrAppDomain domain, Found value) in _statics.Read(field))
            {
                if (look.Types.IsMeant(hit.Type.Module, domain, _path.Module))
                    found.Add((hit.Type.Module, domain, value, hit.Steps, field, hit.IsProperty));
            }
        }
        if (found.Count > 1 && found.Count(f => !f.Value.IsMissing) == 1 && look.IsWhole)
            found.RemoveAll(f => f.Value.IsMissing);        // the others are not in use
        if (found.Count != 1)
        {
            _step = found.Count == 0 ? 0 : found[0].Steps;
            throw Refuse("ambiguous_module", found.Count == 0 ? $"the field has no value in {Text.Quote(_path.Module)}"
                    : $"there are {found.Count} types of this name with values",
                    "put one of data.candidates in front: name!Type.field. An address there is the base of a module, as modules shows it")
                .With("candidates", PlacesOf(found.Select(f => (f.Module, f.Domain)).ToArray()));
        }
        (ClrModule module, _, Found start, int first, ClrField taken, bool auto) = found[0];
        if (!hasSeenAll && !_path.Module.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            Notes.Add($"this is the value in {MayBeOthers(module)}");
        }
        _step = first;
        Note(taken, auto, steps[first].Name);
        _step = first + 1;
        return start;
    }

    /// <summary>Which module it is, when nobody can say that it is the only one.</summary>
    public string MayBeOthers(ClrModule module) => $"{Text.Quote(look.Session.NameOf(module))} at {ObjectsTypes.BaseOf(module)}. Something could not be read "
        + "while the type was looked for, so another module or application domain may have a type of this name, too, with other values: call again, "
        + "or put the name or the address of the module that you mean in front: name!Type";

    /// <summary>
    /// What to put before a path so that it leads to one of these. Modules that were loaded from bytes can all have the same
    /// name, and then their assemblies have others. The same file can also be loaded several times, into one domain or into
    /// several load contexts, and then only the address tells one from the other.
    /// </summary>
    private string[] PlacesOf((ClrModule Module, ClrAppDomain Domain)[] all)
    {
        Func<(ClrModule Module, ClrAppDomain Domain), string?>[] ways =
        [
            p => look.Runtime.AppDomains.Length > 1 ? ObjectsLook.NameOf(p.Domain) : AssemblyModules.NameOf(look.Session, p.Module),
            p => look.Types.AssemblyOf(p.Module).Name,
            p => ObjectsTypes.BaseOf(p.Module),
            p => $"{p.Domain.Name}#{p.Domain.Id}",
        ];
        string?[] places = all.Select(one => ways.Select(way => way(one)).FirstOrDefault(p => p is { Length: > 0 and <= Text.MaxLength }
            && all.Count(a => look.Types.IsMeant(a.Module, a.Domain, p)) == 1)).ToArray();
        return places.Contains(null) ? [] : places.OfType<string>().Take(16).ToArray();
    }

    /// <summary>The types that a name means, for all of their static fields.</summary>
    public List<ClrType> TypesNamed(string written)
    {
        ObjectsTypes finder = look.Types;
        (string module, string name, string unknown) = ObjectsTypes.Split(written, finder.IsPlace);
        string key = ObjectsNames.Key(name);
        List<NamedType> types = finder.Find(new HashSet<string> { ObjectsNames.OpenKey(key) }, module);
        if (types.Count == 0)
        {
            if (finder.FindGeneric(key, module) is [NamedType generic, ..])
                throw NeedsArguments(finder, generic);
            throw unknown.Length != 0 ? finder.NoPlace(unknown)
                : new ObjectsRefusal("type_not_found", $"there is no type {Text.Quote(name)}" + (module.Length != 0 ? $" in {Text.Quote(module)}" : ""),
                    ObjectsTypes.Advice(name, "", "give the full name, namespace included; a nested type is Outer+Inner")).With("similar", finder.Similar(key));
        }
        var found = new List<ClrType>();
        var misses = new List<ObjectsRefusal>();
        foreach (NamedType type in types)
        {
            try
            {
                found.AddRange(Close(finder, type, key));
            }
            catch (ObjectsRefusal e)
            {
                misses.Add(e);
            }
        }
        return found.Count != 0 ? found : throw Best(misses);
    }

    /// <summary>
    /// The refusal that says most. The same type can be there twice, in two application domains for example, and
    /// that one of them is not in use tells nothing about the other.
    /// </summary>
    private static ObjectsRefusal Best(List<ObjectsRefusal> misses) => misses.Find(m => m.Kind != "type_not_found") ?? misses[0];

    /// <summary>Called when the next value is the last one, which is shown at the length that was asked for.</summary>
    public Action? WantLast { get; set; }

    private bool IsLastAfterStart(int used) => used == _path.Steps.Count - 1;

    /// <summary>The type itself, or what the program has made of it with these arguments.</summary>
    private IEnumerable<ClrType> Close(ObjectsTypes finder, NamedType type, string key)
    {
        if (type.Type is not ClrType known)
        {
            if (type.IsGeneric && !key.Contains('<'))
                throw NeedsArguments(finder, type);
            throw new ObjectsRefusal("type_not_found", $"{Text.Quote(type.Name)} is in {Text.Quote(look.Session.NameOf(type.Module) ?? "?")}, "
                + "but the program has not used it yet, so there are no values", "call again after the program has used the type");
        }
        if (!key.Contains('<') || !type.IsGeneric && !type.Module.IsDynamic)
            return !type.IsGeneric ? [known] : throw NeedsArguments(finder, type);
        List<ClrType>? closed = finder.Closed(type);
        ClrType[] exact = closed is null ? [] : ObjectsTypes.WithArguments(look, closed, key).ToArray();
        return exact.Length != 0 ? exact : throw NeedsArguments(finder, type, closed, key);
    }

    private ObjectsRefusal NeedsArguments(ObjectsTypes finder, NamedType type, List<ClrType>? closed = null, string? key = null)
    {
        closed ??= finder.Closed(type);
        string[] names = (closed ?? []).Select(look.NameOf).OfType<string>()
            .Where(n => !n.Contains("System.__Canon", StringComparison.Ordinal)).Select(Text.Cut).Take(32).ToArray();
        string name = Text.Quote(type.Name);
        return (key is null
                ? new ObjectsRefusal("bad_arg", $"{name} is generic, and each variant has its own static fields", "write the type arguments: Type<System.Int32>.field")
                : closed is null
                ? new ObjectsRefusal("not_supported", $"{name} is generic, and with this runtime its variants cannot be listed")
                : new ObjectsRefusal("type_not_found", $"no variant {Text.Quote(key)} of {name} was found"
                    + (look.IsFramework ? "; .NET Framework may have it in a native image, made in advance, and those are not searched" : "")))
            .With("variants", names);
    }

    private ObjectsRefusal NoStatic(ClrType type, string? name, NamedType named)
    {
        string text = Text.Quote(look.NameOf(type) ?? named.Name);
        string[] there = StaticNames(type);
        if (string.IsNullOrEmpty(name))
        {
            _step = Math.Max(0, _step - 1);
            return Refuse("bad_arg", $"{text} is a type, and a type has no value: go on with one of its static fields").With("fields", there);
        }
        string what = Explain(type, name) is string other ? $"{text} has no static field {Text.Quote(name)}: {other}"
            : FieldLevels(type, 0).Any(l => l.Any(f => f.Name == name || ObjectsValues.PropertyOf(f.Name) == name))
            ? $"{Text.Quote(name)} is no static field: every object of {text} has its own. find_objects finds them"
            : $"{text} has no static field {Text.Quote(name)}";
        return Refuse("member_not_found", what).With("fields", there);
    }

    /// <summary>What a name is, if it is something of a type other than a field.</summary>
    private string? Explain(ClrType type, string name)
    {
        for (ClrType? level = type; level is not null && !level.IsArray; level = level.BaseType)
        {
            switch (look.MetadataOf(level.Module)?.OtherMember(level.MetadataToken, name))
            {
                case "property":
                    return "it is a property whose getter computes the value, and no code of the program is run here. The value may be in one of the fields";
                case "event":
                    return "it is an event with its own code";
                case "constant":
                    return "it is a constant, which the compiler has put in the places that use it";
            }
        }
        return null;
    }

    private static string[] StaticNames(ClrType type)
    {
        var fields = new List<ClrField>();
        for (ClrType? level = type; level is not null; level = level.BaseType)
            fields.AddRange(level.StaticFields.Concat<ClrField>(level.ThreadStaticFields));
        return Some(fields.ToArray(), f => Short(ObjectsValues.PropertyOf(f.Name) ?? f.Name));
    }

    // --------------------------------------------------------------- steps ----

    private Found Take(Found of, Step step)
    {
        if (IsLast)
            WantLast?.Invoke();
        if (step.Kind == StepKind.Name && step.Name == "base" && !HasField(of, "base"))
            return Up(of);
        int classes = _classes + _path.Passed.GetValueOrDefault(_step);
        _classes = 0;
        return step.Kind switch
        {
            StepKind.Name => Field(of, step.Name, classes),
            StepKind.Quoted when of.Kind == Found.Array => throw Refuse("bad_arg", $"{Here} is an array, and its items are taken by a number, without quotes"),
            StepKind.Quoted => IsDictionary(of, out ClrType? map) ? Entry(of, map, step)
                : of.Kind == Found.Object && !HasField(of, step.Name, orProperty: true) ? throw NoIndex(of, "is no Dictionary, the only thing that is looked up by a key here")
                : Field(of, step.Name, classes),
            _ => IsDictionary(of, out ClrType? map) ? Entry(of, map, step) : Item(of, step),
        };
    }

    /// <summary>The same object as one of its base class, whose fields of the same name are hidden otherwise.</summary>
    private Found Up(Found of)
    {
        ClrType? type = of.ObjectType;
        for (int i = 0; i <= _classes && type is not null; i++)
            type = type.BaseType;
        if (of.Kind != Found.Object || type is null)
            throw Refuse("member_not_found", $"{Here} has no base class");
        _classes++;
        return of;
    }

    /// <summary>The fields of an object by class, from the given class up.</summary>
    private static List<ClrInstanceField[]> FieldLevels(ClrType type, int classes)
    {
        var levels = new List<ClrInstanceField[]>();
        for (ClrType? level = type; level is not null; level = level.BaseType)
        {
            if (classes-- > 0)
                continue;
            levels.Add(type.Fields.Where(f => f.ContainingType.MetadataToken == level.MetadataToken
                                              && f.ContainingType.Module?.Address == level.Module?.Address).ToArray());
        }
        return levels;
    }

    private static bool HasField(Found of, string name, bool orProperty = false) =>
        (of.Shape?.Type ?? of.ObjectType)?.Fields.Any(f => f.Name == name || (orProperty && ObjectsValues.PropertyOf(f.Name) == name)) == true;

    private Found Field(Found of, string name, int classes)
    {
        if (of.Kind == Found.Array)
        {
            throw Refuse("member_not_found", $"{Here} is an array, which has no fields: its `length` {of.More.First(m => m.Key == "length").Value} "
                + "is in the row that the path has without this step");
        }
        ClrType? type = of.Kind == Found.Struct ? of.Shape!.Type : of.HasParts ? of.ObjectType : null;
        if (type is null)
            throw Refuse("member_not_found", $"{Here} is {(of.Type is string value ? Text.Quote(value) : "a value")}, a value without fields: {Text.Quote(values.Preview(of))}");
        List<ClrInstanceField[]> levels = FieldLevels(type, of.Kind == Found.Struct ? 0 : classes);
        for (int i = 0; i < levels.Count; i++)
        {
            ClrInstanceField[] named = levels[i].Where(f => f.Name == name).ToArray();
            bool isProperty = named.Length == 0;
            if (isProperty)
                named = levels[i].Where(f => ObjectsValues.PropertyOf(f.Name) == name).ToArray();
            if (named.Length == 0)
                continue;
            if (named.Length > 1)
                throw Refuse("bad_arg", $"{named.Length} fields of {Here} are called {Text.Quote(name)}, as no compiler does it", "object shows all of them");
            Note(named[0], isProperty, name);
            for (int hidden = i + 1; hidden < levels.Count; hidden++)
            {
                if (levels[hidden].Any(f => f.Name == name || ObjectsValues.PropertyOf(f.Name) == name))
                {
                    string way = $"{TrimBase(_path.UpTo(_step))}{string.Concat(Enumerable.Repeat(".base", classes + hidden))}.{name}";
                    if (IsQuiet)
                    {
                        Hidden.Add((_step, _path.Passed.GetValueOrDefault(_step) + hidden, named[0].ContainingType, way.TrimStart('.')));
                        break;
                    }
                    Notes.Add($"{Text.Quote(name)} is that of {Text.Quote(look.NameOf(named[0].ContainingType))}; a base class has another one: "
                        + Text.Quote(way));
                    break;
                }
            }
            return of.Kind == Found.Struct
                ? values.Read(of.Data + (uint)named[0].Offset, look.ShapeOf(named[0], of.Shape!.Arguments))
                : values.Read(named[0], of);
        }
        var controls = new ObjectsControls(look, values);
        if (name == "Text" && of.Kind == Found.Object && controls.TextOf(of) is Found text)
        {
            if (!IsQuiet && controls.OwnTextOf(of) is string redefined)
                Notes.Add($"{Text.Quote(redefined)} has a property Text of its own, which may show another text than this one of WinForms");
            if (!IsQuiet)
                Notes.Add($"Text of {(of.Type is string control ? Text.Quote(control) : "the control")} is computed by a getter, which was not run; this is what the control itself knows of it");
            return text;
        }
        string own = of.Type is null ? "it" : Text.Quote(of.Type), what = Explain(type, name) is string other
                ? $"{own} has no field {Text.Quote(name)}: {other}" + (name is "Count" && of.More.Exists(m => m.Key == "count") ? ". The row without this step has `count`" : "")
            : _statics.Find(type, name, out _) is not null ? $"{Text.Quote(name)} is a static field: begin the path with the type, {Text.Quote($"{of.Type}.{name}")}"
            : $"{own} has no field {Text.Quote(name)}";
        throw Refuse("member_not_found", what).With("fields", Names(levels));
    }

    private static string TrimBase(string path)
    {
        while (path.EndsWith(".base", StringComparison.Ordinal))
            path = path[..^5];
        return path;
    }

    private string[] Names(List<ClrInstanceField[]> levels) => Some(levels.SelectMany(l => l).ToArray(),
        f => $"{Short(ObjectsValues.PropertyOf(f.Name) ?? f.Name)}: {Short(look.ShapeOf((ClrField)f).Name)}");

    /// <summary>The first of many names, and how many more there are.</summary>
    private static string[] Some<T>(T[] all, Func<T, string> write)
    {
        IEnumerable<string> names = all.Take(MaxNamed).Select(write);
        return (all.Length > MaxNamed ? names.Append($"... and {all.Length - MaxNamed} more: object and statics list all of them") : names).ToArray();
    }

    private static string Short(string? name) => name is null ? "?" : name.Length > MaxNameLength ? name[..MaxNameLength] + "…" : name;

    private void Note(ClrField field, bool isProperty, string name)
    {
        if (isProperty && !IsQuiet)
        {
            Notes.Add($"{Text.Quote(name)} is an auto-property: its value was read from the field that the compiler made for it, "
                + $"{Text.Quote(field.Name)}, and no getter was run");
        }
    }

    // --------------------------------------------------------------- items ----

    /// <summary>The array or list behind a collection class that only wraps another.</summary>
    private Found Unwrap(Found of)
    {
        for (int i = 0; i < 8 && of is { Kind: Found.Object, ObjectType: not null }; i++)
        {
            ClrType? wrapper = null;
            for (ClrType? level = of.ObjectType; level is not null && wrapper is null; level = level.BaseType)
            {
                if (look.IsCore(level, "System.Collections.ObjectModel.Collection") || look.IsCore(level, "System.Collections.ObjectModel.ReadOnlyCollection"))
                    wrapper = level;
            }
            if (wrapper is null || values.Field(of.Address, wrapper, "items", "list") is not Found inner)
                break;
            of = inner;
        }
        return of;
    }

    /// <summary>The items of an array or a list, and how many of them count.</summary>
    private Found? ItemsOf(Found of, out long count)
    {
        count = 0;
        of = Unwrap(of);
        if (of.Kind == Found.Array)
        {
            count = (int)of.More.First(m => m.Key == "length").Value!;
            return of;
        }
        for (ClrType? level = of.Kind == Found.Object ? of.ObjectType : null; level is not null; level = level.BaseType)
        {
            if (!look.IsCore(level, "System.Collections.Generic.List") && !look.IsCore(level, "System.Collections.ArrayList"))
                continue;
            Found? size = values.Field(of.Address, level, "_size"), items = values.Field(of.Address, level, "_items");
            if (size?.Value is not int used || items?.Kind != Found.Array)
                throw new ObjectsRefusal("read_failed", $"the items of {Here} could not be read");
            int room = (int)items.More.First(m => m.Key == "length").Value!;
            if (used < 0 || used > room)
                throw new ObjectsRefusal("read_failed", $"{Here} claims to have {used} items in an array of {room}");
            count = used;
            return items;
        }
        return null;
    }

    /// <summary>
    /// Whatever has parts may have an indexer of its own. A number or a time certainly has none, and that is known of it, so that
    /// find_objects does not leave the object undecided.
    /// </summary>
    private ObjectsRefusal NoIndex(Found of, string why) => !of.HasParts && of.Kind != Found.Text
        ? Refuse("member_not_found", $"{Here} is {(of.Type is string value ? Text.Quote(value) : "a value")}, a value without items: {Text.Quote(values.Preview(of))}")
        : Refuse("not_supported", $"{(of.Type is string itself ? Text.Quote(itself) : Here)} {why}", "go through its fields; an indexer is code of the program, which is not run")
            .With("fields", of.ObjectType is ClrType type && of.Kind == Found.Object ? Names(FieldLevels(type, 0)) : Array.Empty<string>());

    private Found Item(Found of, Step step)
    {
        if (ItemsOf(of, out long count) is not Found items)
            throw NoIndex(of, "is not an array, a List<T>, a Collection<T> or a Dictionary, and only those can be indexed");
        if (!values.Bounds(items.Address, items.ObjectType!, out int[] lengths, out int[] lower))
            throw new ObjectsRefusal("read_failed", $"the bounds of {Here} could not be read");
        if (step.Numbers.Length != lengths.Length)
            throw Refuse("bad_arg", $"{Here} has {lengths.Length} dimension(s), not {step.Numbers.Length}");
        if (lengths.Length == 1)
            lengths[0] = (int)Math.Min(lengths[0], count);
        long place = 0;
        for (int i = 0; i < lengths.Length; i++)
        {
            long at = step.Numbers[i] - lower[i];
            if (at < 0 || at >= lengths[i])
            {
                throw Refuse("offset_out_of_range", lengths[i] == 0 ? $"{Here} is empty"
                    : $"{Here} has {lengths[i]} item(s), {lower[i]} to {(long)lower[i] + lengths[i] - 1}").With("length", lengths[i]);
            }
            place = place * lengths[i] + at;
        }
        return values.Item(items, place);
    }

    /// <summary>The items or entries that were asked for with [*], and how many there are.</summary>
    public (long Total, List<Row> Rows) All(Found of)
    {
        Pass(of);
        var rows = new List<Row>();
        if (IsDictionary(of, out ClrType? map))
        {
            if (OpenOrEmpty(of, map) is not Entries entries)
                return (0, rows);
            long total = 0;
            for (int i = 0; i < entries.Count; i++)
            {
                if (!entries.IsUsed(i))
                    continue;
                if (total >= look.First && rows.Count < look.Count && !look.Session.IsStopped)
                {
                    look.Seen.Row = rows.Count;
                    Row row = new Row().Set("index", total);
                    row.Set("key", values.Expand(entries.Key(i)).Into(new Row()));
                    rows.Add(values.Expand(entries.Value(i)).Into(row));
                }
                total++;
            }
            look.Seen.Row = -1;
            return (total, rows);
        }
        if (ItemsOf(of, out long count) is not Found items)
            throw Refuse("not_supported", $"{(of.Type is string type ? Text.Quote(type) : Here)} is not an array, a List<T>, a Collection<T> or a Dictionary");
        return (count, Rows(items, count));
    }

    /// <summary>The items of an array that were asked for.</summary>
    /// <param name="isPart">They are inside of a single row of the answer, which is wrong if any of them is.</param>
    public List<Row> Rows(Found array, long count, bool isPart = false)
    {
        var rows = new List<Row>();
        if (!values.Bounds(array.Address, array.ObjectType!, out int[] lengths, out int[] lower))
            return rows;
        for (long i = look.First; i < count && rows.Count < look.Count && !look.Session.IsStopped; i++)
        {
            look.Seen.Row = isPart ? -1 : rows.Count;
            object index = i + lower[0];
            if (lengths.Length > 1)
            {
                long[] places = new long[lengths.Length];
                long rest = i;
                for (int d = lengths.Length - 1; d >= 0; rest /= Math.Max(1, lengths[d--]))
                    places[d] = rest % Math.Max(1, lengths[d]) + lower[d];
                index = places;
            }
            rows.Add(values.Expand(values.Item(array, i)).Into(new Row().Set("index", index)));
        }
        look.Seen.Row = -1;
        return rows;
    }

    // -------------------------------------------------------- dictionaries ----

    private bool IsDictionary(Found of, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out ClrType? map)
    {
        for (map = of.Kind == Found.Object ? of.ObjectType : null; map is not null; map = map.BaseType)
        {
            if (look.IsCore(map, "System.Collections.Generic.Dictionary"))
                return true;
        }
        return false;
    }

    /// <summary>
    /// The entries of a dictionary. They are looked through one by one: the hash of a text is different in
    /// every process, and that of another key can be computed by code of the program.
    /// </summary>
    private sealed class Entries(ObjectsWalk walk, Found array, byte[] memory, int count, Shape shape, Entries.Places at)
    {
        internal readonly record struct Places(ClrInstanceField Key, ClrInstanceField Value, int Mark, bool IsNext);

        public int Count => count;

        public Shape KeyShape { get; } = walk.LookAt(at.Key, shape);

        /// <summary>.NET 10 marks a free entry in the number of the next one, .NET Framework in the hash.</summary>
        public bool IsUsed(int i)
        {
            int mark = BitConverter.ToInt32(memory, i * array.ObjectType!.ComponentSize + at.Mark);
            return at.IsNext ? mark >= -1 : mark >= 0;
        }

        public ReadOnlySpan<byte> KeyBytes(int i) => memory.AsSpan(i * array.ObjectType!.ComponentSize + at.Key.Offset);

        public Found Key(int i) => walk.Entry(array, i, at.Key, shape);

        public Found Value(int i) => walk.Entry(array, i, at.Value, shape);
    }

    private Shape LookAt(ClrInstanceField field, Shape shape) => look.ShapeOf(field, shape.Arguments);

    private Found Entry(Found array, int i, ClrInstanceField field, Shape shape) =>
        values.Read(array.Address + (uint)array.ObjectType!.StaticSize - look.PointerSize
                    + (ulong)i * (uint)array.ObjectType.ComponentSize + (uint)field.Offset, LookAt(field, shape));

    /// <summary>Null when it has never had any.</summary>
    private Entries? OpenOrEmpty(Found of, ClrType map)
    {
        Found? array = values.Field(of.Address, map, "_entries", "entries"), count = values.Field(of.Address, map, "_count", "count");
        if (count?.Value is not int used || array is null || array.IsMissing)
            throw new ObjectsRefusal("read_failed", $"the entries of {Here} could not be read");
        if (array.Kind == Found.Null)
            return null;
        ClrType? entry = array.ObjectType?.ComponentType;
        ClrInstanceField? Named(string name) => entry?.Fields.FirstOrDefault(f => f.Name == name);
        ClrInstanceField? key = Named("key"), value = Named("value"), next = Named("next"), hash = Named("hashCode");
        bool isNew = map.Fields.Any(f => f.Name == "_entries");
        int room = array.Kind == Found.Array ? (int)array.More.First(m => m.Key == "length").Value! : 0;
        if (key is null || value is null || next is null || hash is null || used < 0 || used > room)
            throw new ObjectsRefusal("read_failed", $"the entries of {Here} are not as this runtime keeps them");
        if (used > MaxEntries || (long)used * array.ObjectType!.ComponentSize > 256 << 20)
            throw Refuse("not_supported", $"{Here} has {used} entries, too many to look through");
        byte[] memory = values.Items(array, used) ?? throw new ObjectsRefusal("read_failed", $"the entries of {Here} could not be read");
        string? type = look.NameOf(map);
        return new Entries(this, array, memory, used, look.ShapeOf(entry) with { Arguments = ObjectsNames.ArgumentsOf(type) },
            new Entries.Places(key, value, isNew ? next.Offset : hash.Offset, isNew));
    }

    /// <summary>The value for a key, which is a text or a whole number.</summary>
    private Found Entry(Found of, ClrType map, Step step)
    {
        if (OpenOrEmpty(of, map) is not Entries entries)
            throw Refuse("not_found", $"{Here} is empty").With("count", 0);
        bool isText = step.Kind == StepKind.Quoted;
        Shape key = entries.KeyShape;
        ClrElementType element = key.Kind == ShapeKind.Primitive ? key.Element
            : key.Type is { IsEnum: true } type ? type.Fields.FirstOrDefault(f => f.Name == "value__")?.ElementType ?? ClrElementType.Unknown : ClrElementType.Unknown;
        bool isWhole = element is >= ClrElementType.Int8 and <= ClrElementType.UInt64;
        // A key that is a reference may be declared as anything that a text is: object, IComparable and more.
        if (isText ? key.Kind != ShapeKind.Reference : !isWhole || step.Numbers.Length != 1)
        {
            bool canBeAnything = key.Kind is ShapeKind.Reference or ShapeKind.Unknown && key.Name != "System.String";
            throw Refuse("not_supported", $"the keys of {Here} are {(key.Name is string keys ? Text.Quote(keys) : "of an unknown type")}, and "
                + $"{(isText ? "a text" : "a number")} " + (canBeAnything ? "among such keys cannot be looked up here" : "is none of them"),
                "only texts, and the keys of a dictionary of whole numbers, can be looked up; [*] lists all entries");
        }
        int found = isText ? FindText(entries, step.Name) : FindNumber(entries, step.Numbers[0], ObjectsValues.SizeOf(element, look.PointerSize), element);
        if (found >= 0)
        {
            entries.Key(found);                 // noted, so that it is looked at again with the rest
            return entries.Value(found);
        }
        int count = Enumerable.Range(0, entries.Count).Count(entries.IsUsed);
        if (!look.IsWhole)
            throw new ObjectsRefusal("read_failed", $"{Here} may have this key: some of its keys could not be read");
        ObjectsRefusal none = Refuse("not_found", $"{Here} has no such key among its {count}", "[*] lists all entries").With("count", count);
        if (isText && Comparer(of, map) is string comparer)
            none.With("comparer", comparer).With("compared", "exactly, letter by letter; the program compares keys in its own way");
        throw none;
    }

    /// <summary>The class that compares the keys, if it is not the usual one.</summary>
    private string? Comparer(Found of, ClrType map)
    {
        Found? comparer = values.Field(of.Address, map, "_comparer", "comparer");
        return comparer?.Kind == Found.Object && comparer.Type is string type
            && !type.StartsWith("System.Collections.Generic.GenericEqualityComparer", StringComparison.Ordinal)
            && !type.StartsWith("System.Collections.Generic.NonRandomizedStringEqualityComparer+Default", StringComparison.Ordinal) ? Text.Cut(type) : null;
    }

    private static int FindNumber(Entries entries, long wanted, int size, ClrElementType element)
    {
        for (int i = 0; i < entries.Count; i++)
        {
            if (!entries.IsUsed(i))
                continue;
            ReadOnlySpan<byte> bytes = entries.KeyBytes(i)[..size];
            long key = element switch
            {
                ClrElementType.Int8 => (sbyte)bytes[0],
                ClrElementType.UInt8 => bytes[0],
                ClrElementType.Int16 => MemoryMarshal.Read<short>(bytes),
                ClrElementType.UInt16 => MemoryMarshal.Read<ushort>(bytes),
                ClrElementType.Int32 => MemoryMarshal.Read<int>(bytes),
                ClrElementType.UInt32 => MemoryMarshal.Read<uint>(bytes),
                _ => MemoryMarshal.Read<long>(bytes),
            };
            if (key == wanted)
                return i;
        }
        return -1;
    }

    private bool IsText(ulong methodTable) => (methodTable & ~(ulong)(look.PointerSize - 1)) == look.Heap.StringType.MethodTable;

    private ulong KeyOf(Entries entries, int i)
    {
        ReadOnlySpan<byte> bytes = entries.KeyBytes(i);
        return look.PointerSize == 8 ? MemoryMarshal.Read<ulong>(bytes) : MemoryMarshal.Read<uint>(bytes);
    }

    private int FindText(Entries entries, string wanted)
    {
        byte[] text = Encoding.Unicode.GetBytes(wanted), start = new byte[4 + text.Length];
        BitConverter.TryWriteBytes(start, wanted.Length);
        text.CopyTo(start, 4);
        var keys = new List<(ulong Address, int Index)>();
        for (int i = 0; i < entries.Count; i++)
        {
            if (!entries.IsUsed(i))
                continue;
            keys.Add((KeyOf(entries, i), i));
        }
        // In the order of memory, so that what is read on the way is used.
        keys.Sort();
        look.Reader.Walk(keys.Select(k => new Extent(k.Address, k.Address + look.PointerSize + (uint)start.Length)));
        int found = -1;
        byte[] length = new byte[4], buffer = new byte[start.Length];
        foreach ((ulong address, int index) in keys)
        {
            if (look.Session.IsStopped)
                break;
            if (look.Reader.Read(address + look.PointerSize, length) != 4 || !length.AsSpan().SequenceEqual(start.AsSpan(0, 4)))
                continue;
            // Something else than a text can have the same bytes there.
            if (look.Reader.Read(address + look.PointerSize, buffer) == buffer.Length && buffer.AsSpan().SequenceEqual(start)
                && look.Reader.ReadPointer(address, out ulong methodTable) && IsText(methodTable))
            {
                found = index;
                break;
            }
        }
        look.Reader.Walk([]);
        return found;
    }
}
