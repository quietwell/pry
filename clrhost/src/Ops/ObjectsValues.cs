using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>A value of the target, or why there is none.</summary>
internal sealed class Found
{
    public const string Null = "null", Unreadable = "unreadable", Uninitialized = "uninitialized", Object = "object",
                        Struct = "struct", Array = "array", Text = "string", Delegate = "delegate", InWindow = "in_window";

    public required string Kind { get; init; }

    /// <summary>What it is: of an object its own type, which may be more special than that of the field.</summary>
    public string? Type { get; set; }

    /// <summary>The type of the field, when it is another one.</summary>
    public string? Declared { get; set; }

    /// <summary>A number, a text or the like; objects, structs and arrays have parts instead.</summary>
    public object? Value { get; init; }

    /// <summary>Why there is no value, or what else has to be known about it.</summary>
    public string? Note { get; set; }

    /// <summary>A text as it is, when it has halves of pairs, which <see cref="Value"/> cannot have.</summary>
    public string? Raw { get; init; }

    /// <summary>Whether another value of the same type can be null, although this is no reference.</summary>
    public bool MayBeNull { get; set; }

    /// <summary>The type of an enum's value.</summary>
    public ClrType? EnumType { get; init; }

    /// <summary>The object; 0 for what is no object of its own.</summary>
    public ulong Address { get; init; }

    public ClrType? ObjectType { get; init; }

    /// <summary>Where the fields of a struct are, and what is known of its type.</summary>
    public ulong Data { get; init; }

    public Shape? Shape { get; init; }

    /// <summary>Things that only some kinds have, like the name of an enum's value.</summary>
    public List<(string Key, object? Value)> More { get; } = [];

    public bool HasParts => Kind is Object or Struct or Array or Delegate;

    public bool IsMissing => Kind is Unreadable or Uninitialized;

    public Found With(string key, object? value)
    {
        More.Add((key, value));
        return this;
    }

    /// <summary>Adds the columns of a value to a row.</summary>
    public Row Into(Row row)
    {
        row.Text("type", Type);
        if (Declared is not null && Declared != Type)
            row.Text("declared", Declared);
        row.Set("kind", Kind);
        if (!HasParts)
            row.Set("value", Real.Of(Value));
        if (Address != 0)
            row.Address("address", Address);
        foreach ((string key, object? value) in More)
            row.Set(key, value);
        if (Note is not null)
            row.Text("note", Note);
        return row;
    }
}

/// <summary>
/// Reads values, by the types that the runtime and the metadata give. Every value is either what is in the
/// target's memory, or says why it is not known. No code of the target runs, so no property is ever asked.
/// </summary>
internal sealed class ObjectsValues(ObjectsLook look)
{
    private const int MaxDepth = 4, MaxParts = 64, MaxAllParts = 1024, MaxPreview = 200, MaxPreviewText = 60, MaxCalls = 16;

    private readonly ObjectsSeen _seen = look.Seen;
    private int _parts;                 // of the value that is being expanded, at all depths
    private long _failures;             // of the reader, when it began with the value that it is at

    public static int SizeOf(ClrElementType element, uint pointerSize) => element switch
    {
        ClrElementType.Boolean or ClrElementType.Int8 or ClrElementType.UInt8 => 1,
        ClrElementType.Char or ClrElementType.Int16 or ClrElementType.UInt16 => 2,
        ClrElementType.Int32 or ClrElementType.UInt32 or ClrElementType.Float => 4,
        ClrElementType.Int64 or ClrElementType.UInt64 or ClrElementType.Double => 8,
        ClrElementType.NativeInt or ClrElementType.NativeUInt => (int)pointerSize,
        _ => 0,
    };

    public static Found Missing(string? type, string why) => new() { Kind = Found.Unreadable, Type = type, Note = why };

    /// <summary>The value at an address.</summary>
    public Found Read(ulong address, Shape shape)
    {
        _failures = look.Reader.Failures;
        switch (shape.Kind)
        {
            case ShapeKind.Primitive:
                Span<byte> bytes = stackalloc byte[8];
                bytes = bytes[..SizeOf(shape.Element, look.PointerSize)];
                if (bytes.IsEmpty)
                    return Fail(shape.Name, "values of this type are not read", Gap.Unsupported);
                if (!_seen.Read(address, bytes, isNumber: true))
                    return Fail(shape.Name, "its memory could not be read");
                _seen.AddWhole(address, bytes.Length);
                return Primitive(shape, bytes);
            case ShapeKind.Pointer:
                return _seen.ReadPointer(address, out ulong pointer)
                    ? new Found { Kind = "pointer", Type = shape.Name, Value = Text.Hex(pointer) } : Fail(shape.Name, "its memory could not be read");
            case ShapeKind.Reference:
                return Reference(address, shape.Name);
            case ShapeKind.Struct:
                return ReadStruct(address, shape);
            default:
                return Fail(shape.Name, shape.Problem, shape.Reason, shape.Module);
        }
    }

    /// <summary>The object that a field refers to.</summary>
    public Found Reference(ulong address, string? declared)
    {
        if (!_seen.ReadPointer(address, out ulong target))
            return Fail(declared, "its memory could not be read");
        if (target == 0)
            return new Found { Kind = Found.Null, Type = declared };
        Found found = ObjectAt(target);
        if (declared == "System.String" && found.Kind is not (Found.Text or Found.Unreadable))
            found = Fail(declared, "what it refers to is no text");
        found.Declared = declared;
        if (found.IsMissing)
            found.Type ??= declared;
        return found;
    }

    /// <summary>The object at an address that the runtime itself has given.</summary>
    public Found ObjectAt(ulong address)
    {
        _failures = look.Reader.Failures;
        if (address % look.PointerSize != 0 || !_seen.ReadPointer(address, out ulong methodTable))
            return Fail(null, $"the object at {Text.Hex(address)} could not be read");
        if (look.TypeOf(methodTable) is not ClrType type)
            return look.WhyNameless(methodTable) is string reason ? Fail(null, reason, Gap.Unsupported) : Fail(null, $"what is at {Text.Hex(address)} could not be read, or is no object");
        if (type.IsFree)
            return Fail(null, $"there is no object at {Text.Hex(address)}");
        return ReadObject(address, type);
    }

    public Found ReadObject(ulong address, ClrType type)
    {
        _failures = look.Reader.Failures;
        string? name = look.NameOf(type);
        if (type.IsString)
            return ReadText(address, name);
        if (type.IsArray)
            return ReadArray(address, type, name);
        if (type.IsValueType)
        {
            Shape shape = look.ShapeOf(type);
            Found inside = Read(address + look.PointerSize, shape);
            Found boxed = new()
            {
                Kind = inside.Kind, Type = inside.Type, Value = inside.Value, Note = inside.Note, Data = inside.Data, Shape = inside.Shape,
                Address = address, ObjectType = type, EnumType = inside.EnumType,
            };
            boxed.More.AddRange(inside.More);
            return boxed.With("boxed", true);
        }
        if (IsDelegate(type))
            return ReadDelegate(address, type, name);
        var found = new Found { Kind = Found.Object, Type = name, Address = address, ObjectType = type };
        if (CountOf(address, type) is (int count, bool canBe))
        {
            found.With(canBe ? "count" : "claimed_count", count);
            if (!canBe)
                found.Note = $"its own fields say that it has {count} items, which cannot be: it has no room for them. Something has overwritten it, or it was just being changed";
        }
        return found;
    }

    // ------------------------------------------------------ simple values ----

    private static Found Primitive(Shape shape, ReadOnlySpan<byte> bytes)
    {
        object value = shape.Element switch
        {
            ClrElementType.Boolean => bytes[0] != 0,
            ClrElementType.Int8 => (sbyte)bytes[0],
            ClrElementType.UInt8 => bytes[0],
            ClrElementType.Char => (char)MemoryMarshal.Read<ushort>(bytes),
            ClrElementType.Int16 => MemoryMarshal.Read<short>(bytes),
            ClrElementType.UInt16 => MemoryMarshal.Read<ushort>(bytes),
            ClrElementType.Int32 => MemoryMarshal.Read<int>(bytes),
            ClrElementType.UInt32 => MemoryMarshal.Read<uint>(bytes),
            ClrElementType.Int64 => MemoryMarshal.Read<long>(bytes),
            ClrElementType.UInt64 => MemoryMarshal.Read<ulong>(bytes),
            ClrElementType.Float => MemoryMarshal.Read<float>(bytes),
            ClrElementType.Double => MemoryMarshal.Read<double>(bytes),
            _ => bytes.Length == 8 ? MemoryMarshal.Read<ulong>(bytes) : MemoryMarshal.Read<uint>(bytes),
        };
        switch (value)
        {
            case bool flag:
                return new Found { Kind = "bool", Type = shape.Name, Value = flag };
            case char letter:
                // JSON has no way to write half of a pair, so the number is what counts.
                return new Found { Kind = "char", Type = shape.Name, Value = letter.ToString() }.With("code", (int)letter);
            case float number when !float.IsFinite(number):
                return new Found { Kind = "number", Type = shape.Name, Value = number.ToString(CultureInfo.InvariantCulture) };
            case double number when !double.IsFinite(number):
                return new Found { Kind = "number", Type = shape.Name, Value = number.ToString(CultureInfo.InvariantCulture) };
        }
        return shape.Element is ClrElementType.NativeInt or ClrElementType.NativeUInt
            ? new Found { Kind = "pointer", Type = shape.Name, Value = Text.Hex(Convert.ToUInt64(value, CultureInfo.InvariantCulture)) }
            : new Found { Kind = "number", Type = shape.Name, Value = value };
    }

    private Found ReadText(ulong address, string? name)
    {
        if (!ReadLength(address, out int length))
            return Fail(name, "the length of the text could not be read");
        int from = Math.Min(look.FirstChar, length), wanted = Math.Min(look.MaxChars, length - from);
        // One more on each side tells whether a cut would go through a pair.
        int first = wanted == 0 ? from : Math.Max(0, from - 1), before = from - first, most = wanted == 0 ? 0 : Math.Min(before + wanted + 1, length - first);
        byte[] bytes = new byte[most * 2];
        ulong start = address + look.PointerSize + 4 + (uint)first * 2;
        int got = most == 0 ? 0 : look.Reader.Read(start, bytes) / 2;
        _seen.Add(start, bytes.AsSpan(0, got * 2), isNumber: false);
        if (got <= before && wanted != 0)
            return Fail(name, "the text could not be read").With("length", length);

        ReadOnlySpan<char> all = MemoryMarshal.Cast<byte, char>(bytes.AsSpan(0, got * 2));
        int begin = before, end = Math.Min(begin + wanted, got);
        bool isWhole = got == most;
        if (IsInsidePair(all, begin))
            begin--;                    // whoever goes on with from_char + max_chars has not seen the first half
        if (IsInsidePair(all, end))
            end += end - begin > 1 ? -1 : 1;
        (from, got) = (first + begin, end - begin);
        ReadOnlySpan<char> raw = all[begin..end];
        string text = Encoding.Unicode.GetString(MemoryMarshal.AsBytes(raw));
        bool isCut = from + got < length;
        int broken = CountBroken(raw);
        var found = new Found { Kind = Found.Text, Type = name, Value = text, Address = address, Raw = broken != 0 ? new string(raw) : null };
        found.With("length", length);
        if (from != 0)
            found.With("from_char", from);
        if (isCut)
            found.With("truncated", true);
        if (!isWhole)
            found.Note = "the rest of the text could not be read";
        else if (broken != 0)
            found.Note = $"{broken} character(s) are halves of a pair and shown as U+FFFD";
        return found;
    }

    private static bool IsInsidePair(ReadOnlySpan<char> text, int at) => at > 0 && at < text.Length && char.IsSurrogatePair(text[at - 1], text[at]);

    /// <summary>Characters that are no text by themselves.</summary>
    private static int CountBroken(ReadOnlySpan<char> text)
    {
        int broken = 0;
        for (int i = 0; i < text.Length; i++)
        {
            if (!char.IsSurrogate(text[i]))
                continue;
            if (i + 1 < text.Length && char.IsSurrogatePair(text[i], text[i + 1]))
                i++;
            else
                broken++;
        }
        return broken;
    }

    private bool ReadLength(ulong address, out int length)
    {
        Span<byte> bytes = stackalloc byte[4];
        bool ok = _seen.Read(address + look.PointerSize, bytes);
        length = ok ? BitConverter.ToInt32(bytes) : 0;
        return ok && length >= 0;
    }

    private Found Fail(string? type, string why, Gap? gap = null, ulong module = 0)
    {
        // Whatever the reason, a part of the answer is missing. A refused read is counted already.
        if (gap is Gap reason)
            look.Reader.Miss(reason, module);
        else
            look.Reader.MissUnlessExplained(_failures);
        return Missing(type, why);
    }

    // ------------------------------------------------------------ structs ----

    private Found ReadStruct(ulong address, Shape shape)
    {
        ClrType type = shape.Type!;
        if (type.IsEnum)
            return ReadEnum(address, shape);
        if (look.IsCore(type, "System.Nullable"))
            return ReadNullable(address, shape);
        if (look.IsCore(type, "System.Decimal"))
            return Special(address, shape, 16, "decimal", b => new decimal(
                [BitConverter.ToInt32(b, 8), BitConverter.ToInt32(b, 12), BitConverter.ToInt32(b, 4), BitConverter.ToInt32(b, 0)])
                .ToString(CultureInfo.InvariantCulture));
        if (look.IsCore(type, "System.Guid"))
            return Special(address, shape, 16, "guid", b => new Guid(b).ToString("D"));
        if (look.IsCore(type, "System.TimeSpan"))
            return Special(address, shape, 8, "timespan", b => new TimeSpan(BitConverter.ToInt64(b)).ToString("c", CultureInfo.InvariantCulture));
        if (look.IsCore(type, "System.DateTime"))
            return ReadDate(address, shape);
        if (look.IsCore(type, "System.DateTimeOffset"))
            return ReadDateOffset(address, shape);
        return new Found { Kind = Found.Struct, Type = shape.Name, Data = address, Shape = shape, Note = NoteOf(shape) };
    }

    private Found Special(ulong address, Shape shape, int size, string kind, Func<byte[], string> write)
    {
        byte[] bytes = new byte[size];
        if (!_seen.Read(address, bytes, isNumber: true))
            return Fail(shape.Name, "its memory could not be read");
        _seen.AddWhole(address, size);
        try
        {
            return new Found { Kind = kind, Type = shape.Name, Value = write(bytes) };
        }
        catch (ArgumentException)
        {
            return Fail(shape.Name, $"the bytes {Convert.ToHexStringLower(bytes)} are no valid value of this type");
        }
    }

    private Found ReadDate(ulong address, Shape shape)
    {
        string clock = "";
        Found found = Special(address, shape, 8, "datetime", b => Date(BitConverter.ToUInt64(b), out clock));
        return found.IsMissing ? found : found.With("clock", clock);
    }

    /// <summary>The last letter says UTC as .NET does; the target's time zone, for a local time, is not known here.</summary>
    private static string Date(ulong data, out string clock)
    {
        clock = (data >> 62) switch { 0 => "unspecified", 1 => "utc", _ => "local" };
        return new DateTime((long)(data & 0x3FFF_FFFF_FFFF_FFFF)).ToString("yyyy-MM-ddTHH:mm:ss.FFFFFFF", CultureInfo.InvariantCulture)
            + (clock == "utc" ? "Z" : "");
    }

    private Found ReadDateOffset(ulong address, Shape shape)
    {
        ClrInstanceField? date = shape.Type!.Fields.FirstOrDefault(f => f.Name is "_dateTime" or "m_dateTime");
        Found? offset = Field(address, shape, "_offsetMinutes", "m_offsetMinutes");
        byte[] bytes = new byte[8];
        if (date is null || offset is null || offset.IsMissing || !_seen.Read(address + (uint)date.Offset, bytes, isNumber: true))
            return Fail(shape.Name, "its memory could not be read");
        NoteWhole(address, shape);
        try
        {
            var utc = new DateTimeOffset((long)(BitConverter.ToUInt64(bytes) & 0x3FFF_FFFF_FFFF_FFFF), TimeSpan.Zero);
            var span = TimeSpan.FromMinutes(Convert.ToInt32(offset.Value, CultureInfo.InvariantCulture));
            return new Found
            {
                Kind = "datetime", Type = shape.Name,
                Value = utc.ToOffset(span).ToString("yyyy-MM-ddTHH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture),
            }.With("clock", "offset");
        }
        catch (ArgumentException)
        {
            return Fail(shape.Name, "it holds no valid time");
        }
    }

    private Found ReadNullable(ulong address, Shape shape)
    {
        Found? has = Field(address, shape, "hasValue");
        if (has is null || has.IsMissing || has.Value is not bool isThere)
            return Fail(shape.Name, "it could not be read whether there is a value");
        if (!isThere)
            return new Found { Kind = Found.Null, Type = shape.Name };
        if (Field(address, shape, "value") is not Found found)
            return Fail(shape.Name, "the value could not be read");
        NoteWhole(address, shape);
        found.Type = shape.Name;
        found.MayBeNull = true;
        return found;
    }

    /// <summary>Notes a struct all of whose parts will be in the answer, or in a part of it that stands for all.</summary>
    private void NoteWhole(ulong address, Shape shape)
    {
        if (shape.Type is { IsValueType: true } type)
            _seen.AddWhole(address, type.StaticSize - 2 * (int)look.PointerSize);
    }

    private Found ReadEnum(ulong address, Shape shape)
    {
        ClrType type = shape.Type!;
        ClrInstanceField? inner = type.Fields.FirstOrDefault(f => f.Name == "value__");
        int size = inner is null ? 0 : SizeOf(inner.ElementType, look.PointerSize);
        if (size == 0)
            return Fail(shape.Name, "it could not be read which kind of number it is");
        Span<byte> bytes = stackalloc byte[size];
        if (!_seen.Read(address, bytes, isNumber: true))
            return Fail(shape.Name, "its memory could not be read");
        Found number = Primitive(new Shape(ShapeKind.Primitive, null, inner!.ElementType, null, []), bytes);
        return new Found { Kind = "enum", Type = shape.Name, Value = number.Value, EnumType = type }.With("label", LabelOf(type, bytes));
    }

    /// <summary>The name of an enum's value as .NET writes it; null when it has none.</summary>
    private string? LabelOf(ClrType type, ReadOnlySpan<byte> bytes)
    {
        if (look.MetadataOf(type.Module) is not ObjectsMetadata metadata
            || metadata.EnumNames(type.MetadataToken) is not { Count: > 0 } names)
            return null;
        ulong mask = bytes.Length == 8 ? ulong.MaxValue : (1UL << (bytes.Length * 8)) - 1, value = 0;
        for (int i = bytes.Length - 1; i >= 0; i--)
            value = value << 8 | bytes[i];
        foreach ((string name, ulong known) in names)
        {
            if ((known & mask) == value)
                return Text.Cut(name);
        }
        if (value == 0 || !metadata.HasAttribute(type.MetadataToken, "FlagsAttribute"))
            return null;
        var parts = new List<string>();
        foreach ((string name, ulong known) in names.OrderByDescending(n => n.Value & mask))
        {
            ulong bits = known & mask;
            if (bits != 0 && (value & bits) == bits)
            {
                value -= bits;
                parts.Insert(0, name);
            }
        }
        return value == 0 ? Text.Cut(string.Join(", ", parts)) : null;
    }

    /// <summary>A struct can have more room than its fields say.</summary>
    private string? NoteOf(Shape shape)
    {
        ClrType type = shape.Type!;
        // The compiler of .NET Framework puts a number behind that name.
        return (shape.Name?.TrimEnd("0123456789").EndsWith(">e__FixedBuffer", StringComparison.Ordinal) == true
                || look.MetadataOf(type.Module)?.HasAttribute(type.MetadataToken, "InlineArrayAttribute") == true)
            ? "it holds a row of items, and the only field is the first of them" : null;
    }

    // ------------------------------------------------------------- fields ----

    /// <summary>One field of a struct by one of the names that it had over time; null when it has none of them.</summary>
    private Found? Field(ulong data, Shape shape, params ReadOnlySpan<string> names)
    {
        foreach (string name in names)
        {
            foreach (ClrInstanceField field in shape.Type!.Fields)
            {
                if (field.Name == name)
                    return Read(data + (uint)field.Offset, look.ShapeOf(field, shape.Arguments));
            }
        }
        return null;
    }

    /// <summary>One field of an object, by one of the names that it had over time.</summary>
    public Found? Field(ulong address, ClrType type, params ReadOnlySpan<string> names)
    {
        foreach (string name in names)
        {
            for (int i = type.Fields.Length - 1; i >= 0; i--)
            {
                if (type.Fields[i].Name == name)
                    return Read(type.Fields[i], address);
            }
        }
        return null;
    }

    /// <summary>A field of the object at an address.</summary>
    public Found Read(ClrInstanceField field, ulong address) =>
        field.Offset < 0 ? Fail(null, "the runtime does not say where it is", Gap.Unsupported)
            : Read(address + look.PointerSize + (uint)field.Offset, look.ShapeOf(field));

    /// <summary>A field of an object, with what has to be said when it is the text of a control.</summary>
    public Found Read(ClrInstanceField field, Found of)
    {
        Found found = Read(field, of.Address);
        if (found.Kind == Found.Null && ObjectsControls.IsText(field) && ObjectsControls.IsControl(of.ObjectType))
            new ObjectsControls(look, this).Explain(found, of);
        return found;
    }

    /// <summary>The fields of an object or a struct with their values, those of its own class first.</summary>
    public IEnumerable<(ClrInstanceField Field, Func<Found> Read)> FieldsOf(Found of)
    {
        if (of.Kind == Found.Struct)
        {
            foreach (ClrInstanceField field in of.Shape!.Type!.Fields)
                yield return (field, () => Read(of.Data + (uint)field.Offset, look.ShapeOf(field, of.Shape.Arguments)));
        }
        else if (of.ObjectType is ClrType type)
        {
            // ClrMD gives those of the base classes first.
            foreach (IGrouping<ulong, ClrInstanceField> level in type.Fields.GroupBy(f => f.ContainingType.MethodTable).Reverse())
            {
                foreach (ClrInstanceField field in level)
                    yield return (field, () => Read(field, of));
            }
        }
    }

    /// <summary>The name of a field, and that of the property when the compiler made it for one.</summary>
    public static Row Name(Row row, ClrField field)
    {
        row.Text("name", field.Name);
        if (PropertyOf(field.Name) is string property)
            row.Text("property", property);
        return row;
    }

    public static string? PropertyOf(string? field) =>
        field is not null && field.Length > 1 && field[0] == '<' && field.EndsWith(">k__BackingField", StringComparison.Ordinal) ? field[1..^16] : null;

    /// <summary>The parts of a value as rows inside of its own: the fields of a struct, or the first items of an array.</summary>
    public Found Expand(Found found, bool isWanted = false, int depth = 0)
    {
        if (depth == 0)
            _parts = 0;
        if (found.Kind == Found.Struct || (isWanted && found.Kind == Found.Object))
        {
            if (depth >= MaxDepth)
            {
                found.Note ??= "it is nested too deeply to be shown here: read_path goes on";
                return found;
            }
            if (found.Kind == Found.Struct)
                NoteWhole(found.Data, found.Shape!);
            var parts = new List<Row>();
            int left = 0;
            foreach ((ClrInstanceField field, Func<Found> read) in FieldsOf(found))
            {
                if (parts.Count >= MaxParts || _parts >= MaxAllParts || look.Session.IsStopped)
                {
                    left++;
                    continue;
                }
                _parts++;
                Row row = Name(new Row(), field);
                if (found.ObjectType is not null && field.ContainingType.MethodTable != found.ObjectType.MethodTable && found.Kind == Found.Object)
                    row.Text("declared_by", look.NameOf(field.ContainingType));
                parts.Add(Expand(read(), false, depth + 1).Into(row));
            }
            found.With("fields", parts);
            if (left != 0)
                found.With("more_fields", left);
        }
        return found;
    }

    /// <summary>A value in a few words, for a person to recognize an object by.</summary>
    public string Preview(Found found, int depth = 0)
    {
        switch (found.Kind)
        {
            case Found.Text:
                string text = (string)found.Value!;
                bool isCut = text.Length > MaxPreviewText || found.More.Exists(m => m.Key is "truncated" or "from_char");
                return $"\"{(text.Length > MaxPreviewText ? text[..MaxPreviewText] : text)}{(isCut ? "…" : "")}\"";
            case Found.Null when found.More.Exists(m => m.Key == "hwnd"):
                return Found.InWindow;
            case Found.Null or Found.Unreadable or Found.Uninitialized or Found.InWindow:
                return found.Kind;
            case Found.Array:
                return $"{ShortOf(found.Type)} of {found.More.FirstOrDefault(m => m.Key == "length").Value}";
            case Found.Struct when depth < 2:
                return Words(found, depth + 1);
            case Found.Object or Found.Struct or Found.Delegate:
                object? count = found.More.FirstOrDefault(m => m.Key == "count").Value;
                return count is null ? $"a {ShortOf(found.Type)}" : $"{ShortOf(found.Type)} with {count}";
            case "enum" when found.More.FirstOrDefault(m => m.Key == "label").Value is string label:
                return label;
            case "bool":
                return (bool)found.Value! ? "true" : "false";
            default:
                return Convert.ToString(found.Value, CultureInfo.InvariantCulture) ?? "";
        }
    }

    /// <summary>
    /// The first simple fields of an object: <c>Id=5, Name="widget-5"</c>. One that does not fit is left out whole: a part
    /// of a number looks like another number.
    /// </summary>
    public string Words(Found found, int depth = 0)
    {
        int most = MaxPreview >> depth;
        if (found.Kind == Found.Struct)
            NoteWhole(found.Data, found.Shape!);
        var text = new StringBuilder();
        foreach ((ClrInstanceField field, Func<Found> read) in FieldsOf(found).Take(16))
        {
            string next = $"{Text.Cut(PropertyOf(field.Name) ?? field.Name ?? "?")}={Preview(read(), depth)}";
            if (text.Length != 0)
                next = ", " + next;
            if (text.Length + next.Length > most)
            {
                // so long are only names that the target has made up
                text.Append(text.Length != 0 ? ", " : next[..most]).Append('…');
                break;
            }
            text.Append(next);
        }
        return depth == 0 ? text.ToString() : $"{{{text}}}";
    }

    private static string ShortOf(string? type)
    {
        if (type is null)
            return "object of unknown type";
        int end = type.IndexOf('<');
        int start = type.LastIndexOf('.', (end < 0 ? type.Length : end) - 1 is >= 0 and int from ? from : 0) + 1;
        return Text.Cut(type[start..]);
    }

    // ------------------------------------------------ arrays and the like ----

    private Found ReadArray(ulong address, ClrType type, string? name)
    {
        // ClrMD finds out what the items are only when it gets an array of the type. For pointers it never does.
        if (type.ComponentType is null && PointerItem(name) is null && look.Heap.GetObjectType(address) is ClrType known && known.MethodTable == type.MethodTable)
            type = known;
        if (!ReadLength(address, out int length))
            return Fail(name, "the length of the array could not be read");
        var found = new Found { Kind = Found.Array, Type = name, Address = address, ObjectType = type }.With("length", length);
        if (BoundsSize(type) != 0)
        {
            if (!Bounds(address, type, out int[] lengths, out int[] lower))
                return Fail(name, "the bounds of the array could not be read");
            found.With("lengths", lengths);
            if (lower.Any(l => l != 0))
                found.With("lower_bounds", lower);
        }
        return found;
    }

    private uint HeaderSize(ClrType type) => (uint)type.StaticSize - look.PointerSize;

    /// <summary>What an array has between its length and its items: a one-dimensional one that starts at 0 has nothing.</summary>
    private uint BoundsSize(ClrType type) => HeaderSize(type) - 2 * look.PointerSize;

    public bool Bounds(ulong address, ClrType type, out int[] lengths, out int[] lower)
    {
        const int MaxRank = 32;                 // of any array in .NET
        int rank = Math.Max(1, (int)Math.Min(BoundsSize(type) / 8, MaxRank + 1));
        lengths = new int[rank];
        lower = new int[rank];
        if (BoundsSize(type) == 0)
            return ReadLength(address, out lengths[0]);
        byte[] bytes = new byte[rank * 8];
        if (rank > MaxRank || !_seen.Read(address + 2 * look.PointerSize, bytes))
            return false;
        for (int i = 0; i < rank; i++)
        {
            lengths[i] = BitConverter.ToInt32(bytes, i * 4);
            lower[i] = BitConverter.ToInt32(bytes, (rank + i) * 4);
        }
        return lengths.All(l => l >= 0);
    }

    /// <summary>The item at a place that was found to be inside of the array.</summary>
    public Found Item(Found array, long index)
    {
        ClrType type = array.ObjectType!;
        return Read(array.Address + HeaderSize(type) + (ulong)index * (uint)type.ComponentSize, ItemShape(type));
    }

    /// <summary>The memory of some items, in one piece. Null when it cannot be read.</summary>
    public byte[]? Items(Found array, int count)
    {
        ClrType type = array.ObjectType!;
        byte[] bytes = new byte[(long)count * type.ComponentSize];
        ulong start = array.Address + HeaderSize(type);
        look.Reader.Walk([new Extent(start, start + (uint)bytes.Length)]);
        bool ok = _seen.Read(start, bytes, isNumber: true);
        look.Reader.Walk([]);
        return ok ? bytes : null;
    }

    public Shape ItemShape(ClrType array)
    {
        // A pointer has no type of its own that ClrMD could give, and for void*[] of .NET Framework it gives System.String.
        return PointerItem(look.NameOf(array)) is string pointer ? new Shape(ShapeKind.Pointer, pointer, ClrElementType.Pointer, null, [])
            : look.ShapeOf(array.ComponentType);
    }

    /// <summary>The name of the items of an array of pointers; null for all others.</summary>
    private static string? PointerItem(string? array) =>
        array is not null && array.LastIndexOf('[') is > 1 and int end && array[end - 1] == '*' && array[end - 2] != '\\' ? array[..end] : null;

    /// <summary>
    /// How many items a list or dictionary of .NET holds by its own account, and whether that can be; null for any
    /// other object, or when it cannot be read.
    /// </summary>
    private (int Count, bool CanBe)? CountOf(ulong address, ClrType type)
    {
        for (ClrType? level = type; level is not null; level = level.BaseType)
        {
            if (look.IsCore(level, "System.Collections.Generic.List") || look.IsCore(level, "System.Collections.ArrayList"))
                return Field(address, level, "_size")?.Value is int size && RoomOf(address, level, "_items") is int room ? (size, size >= 0 && size <= room) : null;
            if (look.IsCore(level, "System.Collections.Generic.Dictionary"))
            {
                return Field(address, level, "_count", "count")?.Value is int all && Field(address, level, "_freeCount", "freeCount")?.Value is int free
                    && RoomOf(address, level, "_entries", "entries") is int places
                    ? (unchecked(all - free), all >= 0 && all <= places && free >= 0 && free <= all) : null;
            }
        }
        return null;
    }

    /// <summary>The length of the array in a field; 0 when there is none, and null when that cannot be read.</summary>
    private int? RoomOf(ulong address, ClrType type, params ReadOnlySpan<string> names)
    {
        foreach (string name in names)
        {
            if (type.Fields.FirstOrDefault(f => f.Name == name) is not ClrInstanceField field)
                continue;
            if (!_seen.ReadPointer(address + look.PointerSize + (uint)field.Offset, out ulong array))
                return null;
            return array == 0 ? 0 : ReadLength(array, out int length) ? length : null;
        }
        return null;
    }

    // ---------------------------------------------------------- delegates ----

    private static bool IsDelegate(ClrType type) => type.BaseType?.Name == "System.MulticastDelegate";

    private Found ReadDelegate(ulong address, ClrType type, string? name)
    {
        var found = new Found { Kind = Found.Delegate, Type = name, Address = address, ObjectType = type };
        if (!Raw(address, type, "_invocationCount", out ulong count) || !Raw(address, type, "_invocationList", out ulong list))
            return Fail(name, "the delegate could not be read");
        // Only the delegate of several calls has a list and says how many of its items count.
        Found? parts = count is 0 or > int.MaxValue || list == 0 ? null : ObjectAt(list);
        if (parts?.Kind != Found.Array)
        {
            if (Call(address, type) is not Row call)
                return Fail(name, "the delegate could not be read");
            foreach ((string key, object? value) in call)
                found.With(key, value);
            return found;
        }
        var calls = new List<Row>();
        for (int i = 0; i < (int)Math.Min(count, MaxCalls); i++)
        {
            if (Item(parts, i) is not { Kind: Found.Delegate, ObjectType: ClrType each } one || Call(one.Address, each) is not Row call)
                return Fail(name, "the delegates that it consists of could not be read");
            calls.Add(call);
        }
        return found.With("count", (int)count).With("calls", calls);
    }

    /// <summary>What a delegate for a single method calls, and for which object; null when that could not be read.</summary>
    private Row? Call(ulong address, ClrType type)
    {
        if (!Raw(address, type, "_target", out ulong target) || !Raw(address, type, "_methodPtr", out ulong code)
            || !Raw(address, type, "_methodPtrAux", out ulong real))
            return null;
        // Without an object to call it for, .NET calls a piece of code that drops the first argument, and that has the method.
        bool isFree = real != 0;
        using var finder = new CodeFinder(look.Session, look.Runtime);
        CodeOwner owner = finder.Find(isFree ? real : code);
        var row = new Row();
        if (Methods.SignatureOf(look.Session, owner) is string signature)
        {
            row.Text("method", signature).Text("module", Methods.ModuleOf(look.Session, owner));
        }
        else
        {
            row.Set("method", null).Address("code", isFree ? real : code);
            row.Text("call_note", owner.Note ?? (owner.Kind is CodeKind.Unknown or CodeKind.Method ? "which method it calls could not be read"
                : "no .NET method is at this address; it may be native code"));
        }
        if (!isFree && target != 0)
        {
            if (!_seen.ReadPointer(target, out ulong methodTable) || look.TypeOf(methodTable) is not ClrType on)
                return null;
            row.Text("target_type", look.NameOf(on)).Address("target", target);
        }
        return row;
    }

    /// <summary>A field that is as wide as a pointer, as it is.</summary>
    private bool Raw(ulong address, ClrType type, string name, out ulong value)
    {
        value = 0;
        return type.Fields.FirstOrDefault(f => f.Name == name) is ClrInstanceField field
            && _seen.ReadPointer(address + look.PointerSize + (uint)field.Offset, out value);
    }
}
