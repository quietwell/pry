using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>The objects of a type, on request only those whose fields have certain values.</summary>
internal sealed class FindObjects : IOp
{
    private const int MaxObjects = 2_000_000, MaxConditions = 16;

    public string Name => "find_objects";

    public object Run(Session s, JsonElement args)
    {
        string name = Args.Text(args, "type").Trim();
        if (name.Length is 0 or > 4096)
            throw new OpException("bad_arg", "'type' has to be the full name of a type", "heap_stat lists the types that have objects");
        bool derived = Args.Flag(args, "derived");
        List<Condition> where = Condition.Of(args);
        var search = new Search(s, name, derived, where);
        ObjectsLook.Attempt(s, () => search.Run(args));
        return new
        {
            rows = search.Rows,
            objects = search.Scanned, of_type = search.OfType, matches = search.Matches, undecided = search.Undecided,
            whole = search.IsWhole, in_windows = search.InWindows, named = search.Named, hidden = search.Hidden, similar = search.Similar, refusal = search.Refusal, calm = search.IsCalm, token = search.Token,
        };
    }

    /// <summary>A path from the object, and what has to be there.</summary>
    private sealed record Condition(string Name, ObjectsPath Path, ObjectsWanted Wanted)
    {
        /// <summary>How many objects have a value there that could have been the wanted one.</summary>
        public long Compared { get; set; }

        /// <summary>For how many objects it was looked at, or did not have to be.</summary>
        public long Tried { get; set; }

        /// <summary>How many objects have a value there that could not be read.</summary>
        public long Unread { get; set; }

        /// <summary>How many objects have a null there, and so have the field.</summary>
        public long Empty { get; set; }

        /// <summary>The first class whose field of this name hides one of a base class, and what leads to that one.</summary>
        public (string? Type, string Other)? Hidden { get; set; }

        /// <summary>The first reason why it makes no sense for an object.</summary>
        public ObjectsRefusal? Problem { get; set; }

        public static List<Condition> Of(JsonElement args)
        {
            var all = new List<Condition>();
            if (!args.TryGetProperty("where", out JsonElement where) || where.ValueKind == JsonValueKind.Null)
                return all;
            if (where.ValueKind != JsonValueKind.Object)
                throw new OpException("bad_arg", "'where' has to be an object of field: value");
            foreach (JsonProperty condition in where.EnumerateObject())
            {
                string name = Args.NameOf(condition, "where");
                if (condition.Value.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                    throw new OpException("bad_arg", $"the value for {Text.Quote(name)} has to be a text, a number, true, false or null");
                all.Add(new Condition(name, ObjectsPath.ParseRelative(name), new ObjectsWanted(condition.Value.Clone())));
            }
            return all.Count <= MaxConditions ? all : throw new OpException("bad_arg", $"at most {MaxConditions} conditions");
        }
    }

    private sealed class Search(Session s, string name, bool derived, List<Condition> where)
    {
        private string _key = "", _place = "";
        private readonly Dictionary<ulong, bool> _wanted = new();
        private readonly HashSet<ulong> _tried = [];
        private readonly Dictionary<ulong, string?> _objects = [];      // that conditions name by address, and what they are
        private readonly HashSet<ulong> _notThere = [];                 // what may be an address, but there is no object
        private bool _isBeyond;                 // whether this tool cannot do a step for some of the objects
        private readonly Dictionary<ulong, Condition> _lacking = new();     // types of which no object can fit, and why
        private ObjectsLook _look = null!;
        private ObjectsValues _values = null!;
        private ObjectsWalk _walk = null!;

        public RowList Rows { get; } = new(s.Reader);

        /// <summary>How many objects of any type were looked at; null when the heap was not walked.</summary>
        public long? Scanned { get; private set; }

        public long? OfType { get; private set; }

        public long? Matches { get; private set; }

        /// <summary>Objects of which a condition could not be read.</summary>
        public int Undecided { get; private set; }

        /// <summary>Whether all objects were seen and compared; what is missing after that is only in the previews.</summary>
        public bool IsWhole { get; private set; }

        /// <summary>Controls whose text only Windows knows.</summary>
        public int InWindows { get; private set; }

        /// <summary>The objects that conditions name by their address: what is there now.</summary>
        public object[] Named => _objects.Select(o => new { address = Text.Hex(o.Key), type = Text.Cut(o.Value ?? "?") })
            .Concat(_notThere.Select(a => new { address = Text.Hex(a), type = "" })).ToArray();

        /// <summary>Conditions for which there are several fields of the same name in an object.</summary>
        public object[] Hidden => where.Where(c => c.Hidden is not null)
            .Select(c => new { name = Text.Cut(c.Name), type = Text.Cut(c.Hidden!.Value.Type ?? "?"), other = Text.Cut(c.Hidden.Value.Other) }).ToArray();

        public string[] Similar { get; private set; } = [];

        public object? Refusal { get; private set; }

        public string? Token { get; private set; }

        public bool IsCalm { get; private set; }

        public void Run(JsonElement args)
        {
            _look = new ObjectsLook(s, args);
            _values = new ObjectsValues(_look);
            _walk = new ObjectsWalk(_look, _values) { IsQuiet = true };
            try
            {
                Look();
            }
            catch (ObjectsRefusal e)
            {
                Refusal = _look.Refuse(e);
            }
            Token = _look.Token;
            IsCalm = _look.Heap.CanWalkHeap;
        }

        private void Look()
        {
            (_place, string own, string unknown) = ObjectsTypes.Split(name, _look.Types.IsPlace);
            _key = ObjectsNames.Key(own);
            var found = new List<(ulong Address, ulong Size, ClrType Type)>();
            long all = 0;
            var others = new Dictionary<ulong, ClrType>();
            var walk = new HeapWalk(s, _look.Heap)
            {
                OnObject = (type, address, size) =>
                {
                    if (!IsWanted(type))
                    {
                        others.TryAdd(type.MethodTable, type);
                        return;
                    }
                    all++;
                    if (found.Count < MaxObjects)
                        found.Add((address, size, type));
                },
            };
            walk.Run();
            Scanned = walk.Objects;
            OfType = all;
            if (all > found.Count)
                s.Reader.Miss(Gap.Cut);
            if (all == 0 && unknown.Length != 0)
                throw _look.Types.NoPlace(unknown);
            if (all == 0 && own.Contains("::", StringComparison.Ordinal))
                throw new ObjectsRefusal("type_not_found", $"there are no objects of a type {Text.Quote(own)}", ObjectsTypes.Advice(own, "", ""));
            if (all == 0)
                Similar = Like(others.Values);

            List<(ulong Address, ulong Size, ClrType Type)> matching = where.Count == 0 ? found : Filter(found);
            Matches = where.Count == 0 ? all : matching.Count;
            IsWhole = _look.IsWhole;
            foreach ((ulong address, ulong size, ClrType type) in matching.Skip(_look.First).Take(_look.Count))
            {
                if (s.IsStopped || Rows.IsFull)
                    break;
                _look.Seen.Row = Rows.Count;
                if (!s.AttemptOne(() => Rows.Add(Describe(address, size, type))))
                    Rows.Add(new Row().Address("address", address).Text("type", _look.NameOf(type)).Set("size", size).Set("preview", null));
            }
            _look.Seen.Row = -1;
        }

        private bool IsWanted(ClrType type)
        {
            if (_wanted.TryGetValue(type.MethodTable, out bool known))
                return known;
            bool isWanted = false;
            // The place is that of the type which is named, and not of those that are derived from it.
            for (ClrType? level = type.IsFree ? null : type; level is not null && !isWanted; level = derived ? level.BaseType : null)
            {
                if (_look.NameOf(level) is not string own)
                    continue;
                isWanted = ObjectsNames.IsMeant(_key, own) && (_place.Length == 0 || (level.Module is ClrModule module && _look.Types.IsNamed(module, _place)));
            }
            return _wanted[type.MethodTable] = isWanted;
        }

        private string[] Like(IEnumerable<ClrType> types)
        {
            string open = ObjectsNames.OpenKey(_key), last = open[(open.LastIndexOf('.') + 1)..].Split('`')[0];
            return last.Length < 3 ? [] : types.Select(_look.NameOf).OfType<string>()
                .Where(n => n.Contains(last, StringComparison.OrdinalIgnoreCase)).OrderBy(n => n.Length).Select(Text.Cut).Distinct().Take(8).ToArray();
        }

        private List<(ulong, ulong, ClrType)> Filter(List<(ulong Address, ulong Size, ClrType Type)> found)
        {
            var matching = new List<(ulong, ulong, ClrType)>();
            int usual = _look.MaxChars;
            int most = where.Max(c => c.Wanted.Length);
            _look.MaxChars = Math.Max(1, most);
            _look.Seen.IsOff = true;            // the few that end up in the answer are looked at once more
            foreach ((ulong address, ulong size, ClrType type) in found)
            {
                if (s.IsStopped)
                    break;
                switch (Fits(address, type))
                {
                    case true:
                        matching.Add((address, size, type));
                        break;
                    case null:
                        Undecided++;
                        break;
                }
            }
            _look.Seen.IsOff = false;
            _look.MaxChars = usual;
            // One that fits none of them, whatever it is compared with, is a mistake: a name that is not there, or a text
            // for a number. "0 objects" would be true, and would be taken for something else. But a value that was not read
            // may be one that can be compared.
            foreach (Condition condition in where)
            {
                if (condition.Problem is null || condition.Compared + condition.Unread != 0 || condition.Tried != found.Count || found.Count == 0)
                    continue;
                if (condition.Problem.Kind != "member_not_found" || condition.Empty == 0)       // a null is no value, but there is a field
                    throw condition.Problem;
            }
            if (_isBeyond)
                s.Reader.Miss(Gap.Unsupported);
            return matching;
        }

        /// <summary>Whether an object fits all conditions; null when that cannot be told.</summary>
        private bool? Fits(ulong address, ClrType type)
        {
            if (_lacking.TryGetValue(type.MethodTable, out Condition? lacking))
            {
                lacking.Tried++;
                return false;
            }
            bool isFirst = _tried.Add(type.MethodTable);    // of its type; all conditions are looked at for this one
            Found start = _values.ReadObject(address, type);
            bool? fits = true;
            foreach (Condition condition in where)
            {
                condition.Tried++;
                switch (Compare(condition, start, type))
                {
                    case Fit.No or Fit.Null or Fit.Other or Fit.Never:
                        fits = false;
                        break;
                    case Fit.Unknown when fits == true:
                        fits = null;
                        break;
                }
                if (fits == false && !isFirst)
                    break;
            }
            return fits;
        }

        /// <summary>
        /// Compares with every field of that name: a class can have one that hides another of its base class, and nobody who writes the
        /// name knows of that. It is enough if one of them fits, so "none" is right for all of them.
        /// </summary>
        private Fit Compare(Condition condition, Found start, ClrType type)
        {
            const int MostFields = 32;
            var open = new Queue<(ObjectsPath Path, int From)>([(condition.Path, 0)]);
            Fit fit = Fit.Never;
            ObjectsRefusal? problem = null;
            bool hasLeft = false, isEmpty = false, isUnread = false;
            for (int tried = 0; fit != Fit.Yes && open.TryDequeue(out (ObjectsPath Path, int From) next); tried++)
            {
                if (tried == MostFields)
                {
                    _isBeyond = true;
                    fit = Fit.Unknown;
                    break;
                }
                (Fit one, ObjectsRefusal? why) = CompareOne(condition, next.Path, start, ref isEmpty);
                hasLeft |= _walk.HasLeft;
                isUnread |= one == Fit.Unknown && why is null;
                problem ??= why;
                if (Weight(one) > Weight(fit))
                    fit = one;
                foreach ((int step, int classes, ClrType taken, string other) in _walk.Hidden)
                {
                    condition.Hidden ??= (_look.NameOf(taken), other);
                    if (step >= next.From)                  // the others come from the path before this one
                        open.Enqueue((next.Path.Passing(step, classes), step));
                }
            }

            if (fit is Fit.Yes or Fit.No)
                condition.Compared++;
            if (fit == Fit.Unknown && isUnread)
                condition.Unread++;
            if (isEmpty)
                condition.Empty++;
            // That one type lacks the field says less than what the field of another type can never be.
            if (fit is Fit.Unknown or Fit.Other or Fit.Never && condition.Problem is null or { Kind: "member_not_found" })
                condition.Problem = problem ?? condition.Problem;
            // It makes no sense for this object, and so for none of its type, unless the way there went through another object.
            if (fit == Fit.Never && !hasLeft)
                _lacking.TryAdd(type.MethodTable, condition);
            return fit;

            static int Weight(Fit fit) => fit switch { Fit.Yes => 5, Fit.Unknown => 4, Fit.No => 3, Fit.Null => 2, Fit.Other => 1, _ => 0 };
        }

        /// <summary>Compares with one field. The refusal says why that makes no sense, or that this tool cannot do it.</summary>
        private (Fit Fit, ObjectsRefusal? Why) CompareOne(Condition condition, ObjectsPath path, Found start, ref bool isEmpty)
        {
            try
            {
                Found value = _walk.Follow(path, start);
                if (ReferenceEquals(value, ObjectsWalk.Nothing))
                    return (Fit.Null, null);
                isEmpty |= value.Kind == Found.Null;
                if (value.Kind == Found.InWindow)
                    InWindows++;
                Fit fit = condition.Wanted.Compare(value, _look, out string why);
                if (condition.Wanted.Address != 0 && value.Address != 0)
                    Name(condition, isAddress: value.HasParts);
                return (fit, fit switch
                {
                    Fit.Other => new ObjectsRefusal("bad_arg", $"no object has {condition.Wanted} in {Text.Quote(condition.Name)}: {why}"),
                    Fit.Never => new ObjectsRefusal("bad_arg", $"{Text.Quote(condition.Name)} is {Text.Quote(value.Type)}, which can never be {condition.Wanted}: {why}"),
                    _ => null,
                });
            }
            catch (ObjectsRefusal e) when (e.Kind != "invalid_address")
            {
                return e.Kind switch
                {
                    "offset_out_of_range" or "not_found" => (Fit.No, null),
                    "read_failed" => (Fit.Unknown, null),
                    "not_supported" => (Beyond(), e),               // it is there, and may be the wanted one
                    _ => (Fit.Never, e),
                };
            }

            Fit Beyond()
            {
                _isBeyond = true;
                return Fit.Unknown;
            }
        }

        /// <summary>
        /// Makes sure that there is an object where a condition says so. If it has moved since somebody saw the address, then
        /// nothing refers to that any more, and "none" would be taken for "nobody holds it".
        /// </summary>
        /// <param name="condition">What names it.</param>
        /// <param name="isAddress">Whether nothing else can be meant. A text or a number can look like an address.</param>
        private void Name(Condition condition, bool isAddress)
        {
            ulong address = condition.Wanted.Address;
            if (_objects.ContainsKey(address) || (!isAddress && _notThere.Contains(address)))
                return;
            if (_look.ObjectAt(address, out string why) is not ClrType there)
            {
                if (!isAddress)
                {
                    _notThere.Add(address);
                    return;
                }
                throw new ObjectsRefusal("invalid_address", $"{Text.Quote(condition.Name)} is compared with the object at {Text.Hex(address)}, but there is none: {why}",
                    "the garbage collector moves objects, so an address from an earlier answer may be out of date. "
                    + "Find the object again with find_objects or read_path, or ask a dump, where nothing moves");
            }
            _objects[address] = _look.NameOf(there);
        }

        private Row Describe(ulong address, ulong size, ClrType type)
        {
            _look.Seen.ReadPointer(address, out _);
            if (where.Count != 0)
                Fits(address, type);
            Found found = _values.ReadObject(address, type);
            Row row = new Row().Address("address", address).Text("type", _look.NameOf(type)).Set("size", size)
                .Set("generation", ObjectInfo.GenerationOf(_look, address));
            row.Set("preview", found.HasParts && found.Kind is Found.Object or Found.Struct && found.More.All(m => m.Key != "count")
                ? _values.Words(found) : _values.Preview(found));
            if (ObjectsControls.IsControl(type) && new ObjectsControls(_look, _values).Describe(found) is Row control)
                row.Set("control", control);
            return row;
        }
    }
}
