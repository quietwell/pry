using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Text;
using System.Threading;

namespace Pry.ClrHost.Ops;

/// <summary>
/// Something of an assembly that can be decompiled by itself. <paramref name="Native"/>: the address, from the start of the
/// image, of a method that is machine code. <paramref name="IsElsewhere"/>: that is, of the image that this one was made of.
/// </summary>
internal sealed record Member(EntityHandle Handle, string Kind, string? Name, int? ILSize = null, string? Problem = null, int? Native = null,
                              bool IsElsewhere = false)
{
    public Row ToRow()
    {
        Row row = new Row().Set("token", AssemblyTypes.TokenOf(Handle)).Set("kind", Kind).Text("name", Name);
        if (ILSize is not null)
            row.Set("il_size", ILSize);
        if (Native is int address)
            row.Address("native_rva", (ulong)address).Set("is_elsewhere", IsElsewhere);
        if (Problem is not null)
            row.Text("problem", Problem);
        return row;
    }
}

/// <summary>
/// The types of an assembly by name. The metadata is the target's, and may have been made to mislead: rows can point
/// anywhere, or in a circle.
/// </summary>
internal sealed class AssemblyTypes
{
    private const int MaxNesting = 64;
    private const int MaxNamed = 10;

    private readonly MetadataReader _md;
    private readonly CancellationToken _cancelled;
    private readonly string?[] _names;          // by row number - 1; null when there is no telling, and for long ones
    private Dictionary<EntityHandle, TypeDefinitionHandle>? _owners;

    public AssemblyTypes(MetadataReader md, CancellationToken cancelled)
    {
        _md = md;
        _cancelled = cancelled;
        _names = new string?[md.TypeDefinitions.Count];
        for (int i = 0; i < _names.Length; i++)
        {
            cancelled.ThrowIfCancellationRequested();
            _names[i] = Build(MetadataTokens.TypeDefinitionHandle(i + 1), Text.MaxLength, out _);
        }
    }

    public int Count => _names.Length;

    public static string TokenOf(EntityHandle handle) => $"0x{MetadataTokens.GetToken(handle):x8}";

    /// <summary>
    /// The name as reflection writes it, like "App.Outer`1+Inner". Null when it cannot be read or the type is nested in
    /// itself. Of a long one it is only the start, but more than <see cref="Text.MaxLength"/>, so that a row says that it is cut.
    /// </summary>
    public string? NameOf(TypeDefinitionHandle type) => _names[MetadataTokens.GetRowNumber(type) - 1] ?? Build(type, null, out _);

    /// <summary>Why <see cref="NameOf"/> is null.</summary>
    public string WhyNoName(TypeDefinitionHandle type)
    {
        Build(type, null, out string why);
        return why;
    }

    public bool IsNested(TypeDefinitionHandle type) => !_md.GetTypeDefinition(type).GetDeclaringType().IsNil;

    // --------------------------------------------------------------- by name ----

    /// <summary>
    /// The type with this name. Nested ones may be written with '+', '/' or '.', generic ones like "List`1", "List&lt;T&gt;",
    /// "List&lt;System.Int32&gt;" or plainly "List". When only the case differs, that is good enough as well.
    /// </summary>
    public TypeDefinitionHandle Find(string wanted)
    {
        string plain = Plain(wanted), dotted = Dotted(plain), bare = WithoutArity(dotted);
        // Long names are not kept, because there may be a million of them, all of them megabytes. Written without "`1" and
        // the like, one that is a little shorter may mean a long one as well.
        int most = plain.Length + 4 * MaxNesting;
        Func<int, string?> nameAt = most <= Text.MaxLength ? i => _names[i] : i => _names[i] ?? LongName(i, most);
        foreach (Func<string, bool> fits in (Func<string, bool>[])[
            name => name == wanted,
            name => name == plain,
            name => Dotted(name) == dotted,
            name => WithoutArity(Dotted(name)) == bare,
            name => WithoutArity(Dotted(name)).Equals(bare, StringComparison.OrdinalIgnoreCase)])
        {
            int[] found = Enumerable.Range(0, _names.Length).Where(i => nameAt(i) is string name && fits(name)).Take(MaxNamed + 1).ToArray();
            if (found.Length == 1)
                return MetadataTokens.TypeDefinitionHandle(found[0] + 1);
            if (found.Length > 1)
            {
                throw new OpException("bad_arg", $"more than one type fits {Text.Quote(wanted)}",
                    "pass one of these as token=: " + string.Join(", ", found.Take(MaxNamed).Select(i =>
                        Told(i))));
            }
        }
        throw NotFound(wanted, plain);
    }

    private OpException NotFound(string wanted, string plain)
    {
        string error = $"no type {Text.Quote(wanted)} is in this module, which has {_names.Length}";
        if (plain.LastIndexOf('.') is var dot and > 0 && MembersNamed(plain[..dot], plain[(dot + 1)..]) is { Length: > 0 } members)
            return new OpException("type_not_found", error + "; it is a member of a type", "pass one of these: " + members);
        string[] near = Near.To(plain, _names.OfType<string>().Distinct(), MaxNamed, LastPart);
        return new OpException("type_not_found", error, near.Length != 0
            ? "similar ones, to be passed as token=: " + string.Join(", ", near.Select(n => Told(Array.IndexOf(_names, n))))
            : "bin_manage(action='dotnet', category='types') lists the types of a file");
    }

    /// <summary>A type for a sentence. Its name is quoted, which changes some characters, so the token goes with it.</summary>
    private string Told(int index)
    {
        TypeDefinitionHandle type = MetadataTokens.TypeDefinitionHandle(index + 1);
        return $"{TokenOf(type)} {Text.Quote(NameOf(type))}";
    }

    private string? LongName(int index, int most)
    {
        _cancelled.ThrowIfCancellationRequested();
        return Build(MetadataTokens.TypeDefinitionHandle(index + 1), most, out _);
    }

    /// <summary>For "App.Main.Run", which is no type: the methods and others called Run of App.Main, or of App.Main`1.</summary>
    private string MembersNamed(string type, string name)
    {
        type = WithoutArity(Dotted(type));
        int[] found = Enumerable.Range(0, _names.Length).Where(i => _names[i] is string n && WithoutArity(Dotted(n)) == type).Take(2).ToArray();
        return found.Length != 1 ? "" : string.Join(", ", MembersOf(MetadataTokens.TypeDefinitionHandle(found[0] + 1))
            .Where(m => name.Length <= Text.MaxLength && m.Name == name).Take(MaxNamed).Select(m => $"token='{TokenOf(m.Handle)}' ({m.Kind})"));
    }

    /// <summary>
    /// The name in the form of <see cref="NameOf"/>: arguments in angle brackets become their number, and an array
    /// becomes its element. A bracket at the start of a name belongs to it: the compiler makes names like "&lt;Run&gt;d__5".
    /// </summary>
    internal static string Plain(string name)
    {
        name = name.Trim();
        while (name.EndsWith(']') && name.LastIndexOf('[') is var open and > 0 && !name.AsSpan(open + 1).TrimEnd(']').ContainsAnyExcept(',', '*'))
            name = name[..open];
        var plain = new StringBuilder(name.Length);
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            if (c != '<')
            {
                plain.Append(c == '/' ? '+' : c);
                continue;
            }
            int depth = 0, count = 1, end = i;
            for (; end < name.Length; end++)
            {
                depth += name[end] switch { '<' or '[' => 1, '>' or ']' => -1, _ => 0 };
                if (depth == 0)
                    break;
                count += name[end] == ',' && depth == 1 ? 1 : 0;
            }
            bool isPartOfName = plain.Length == 0 || plain[^1] is '.' or '+';
            if (isPartOfName || end == name.Length)
                plain.Append(name, i, Math.Min(end + 1, name.Length) - i);
            else
                plain.Append('`').Append(count);
            i = end;
        }
        return plain.ToString();
    }

    private static string Dotted(string name) => name.Replace('+', '.');

    private static string WithoutArity(string name)
    {
        if (!name.Contains('`', StringComparison.Ordinal))
            return name;
        var bare = new StringBuilder(name.Length);
        for (int i = 0; i < name.Length; i++)
        {
            if (name[i] != '`')
                bare.Append(name[i]);
            else
                while (i + 1 < name.Length && char.IsAsciiDigit(name[i + 1]))
                    i++;
        }
        return bare.ToString();
    }

    /// <summary>"List" of "System.Collections.Generic.List`1".</summary>
    private static string LastPart(string name)
    {
        string bare = WithoutArity(name);
        int start = bare.AsSpan().LastIndexOfAny('.', '+') + 1;
        return start < bare.Length ? bare[start..] : bare;
    }

    // -------------------------------------------------------------- by token ----

    /// <summary>The type, method, field, property or event that a token stands for.</summary>
    public EntityHandle Resolve(int token)
    {
        int table = token >>> 24, row = token & 0xFFFFFF;
        TableIndex? index = table switch
        {
            0x02 => TableIndex.TypeDef,
            0x04 => TableIndex.Field,
            0x06 => TableIndex.MethodDef,
            0x14 => TableIndex.Event,
            0x17 => TableIndex.Property,
            _ => null,
        };
        if (index is null)
        {
            string what = table switch
            {
                0x01 or 0x0A or 0x1B or 0x2B => " It refers to something that is defined elsewhere, or to one form of a generic one",
                _ => "",
            };
            throw new OpException("bad_arg", $"0x{token:x8} is not the token of a type, method, field, property or event.{what}",
                "those begin with 0x02, 0x06, 0x04, 0x17 and 0x14");
        }
        int count = _md.GetTableRowCount(index.Value);
        if (row == 0 || row > count)
            throw new OpException("member_not_found", $"0x{token:x8} is not in this module: its {index} table has {count} rows",
                                  "a token is only good for the module it is from");
        return MetadataTokens.EntityHandle(token);
    }

    public static string KindOf(EntityHandle handle) => handle.Kind switch
    {
        HandleKind.TypeDefinition => "type",
        HandleKind.MethodDefinition => "method",
        HandleKind.FieldDefinition => "field",
        HandleKind.PropertyDefinition => "property",
        _ => "event",
    };

    /// <summary>The type that a member belongs to; for a type, itself.</summary>
    public TypeDefinitionHandle OwnerOf(EntityHandle handle) => handle.Kind switch
    {
        HandleKind.TypeDefinition => (TypeDefinitionHandle)handle,
        HandleKind.MethodDefinition => _md.GetMethodDefinition((MethodDefinitionHandle)handle).GetDeclaringType(),
        HandleKind.FieldDefinition => _md.GetFieldDefinition((FieldDefinitionHandle)handle).GetDeclaringType(),
        _ => (_owners ??= PropertyOwners()).GetValueOrDefault(handle),
    };

    /// <summary>What the member is called, without its type.</summary>
    public string? MemberName(EntityHandle handle) => handle.Kind switch
    {
        HandleKind.TypeDefinition => NameOf((TypeDefinitionHandle)handle),
        HandleKind.MethodDefinition => Read(_md.GetMethodDefinition((MethodDefinitionHandle)handle).Name, Text.MaxLength),
        HandleKind.FieldDefinition => Read(_md.GetFieldDefinition((FieldDefinitionHandle)handle).Name, Text.MaxLength),
        HandleKind.PropertyDefinition => Read(_md.GetPropertyDefinition((PropertyDefinitionHandle)handle).Name, Text.MaxLength),
        _ => Read(_md.GetEventDefinition((EventDefinitionHandle)handle).Name, Text.MaxLength),
    };

    /// <summary>The methods that belong to the properties and events of a type.</summary>
    public HashSet<EntityHandle> AccessorsOf(TypeDefinitionHandle type)
    {
        TypeDefinition definition = _md.GetTypeDefinition(type);
        var all = new HashSet<EntityHandle>();
        foreach (PropertyAccessors of in definition.GetProperties().Select(h => _md.GetPropertyDefinition(h).GetAccessors()))
            all.UnionWith([of.Getter, of.Setter, .. of.Others.Select(o => (EntityHandle)o)]);
        foreach (EventAccessors of in definition.GetEvents().Select(h => _md.GetEventDefinition(h).GetAccessors()))
            all.UnionWith([of.Adder, of.Remover, of.Raiser, .. of.Others.Select(o => (EntityHandle)o)]);
        return all;
    }

    /// <summary>What a type consists of. Methods of properties and events are among the methods.</summary>
    public IEnumerable<Member> MembersOf(TypeDefinitionHandle type)
    {
        TypeDefinition definition = _md.GetTypeDefinition(type);
        IEnumerable<EntityHandle> all = definition.GetMethods().Select(h => (EntityHandle)h)
            .Concat(definition.GetProperties().Select(h => (EntityHandle)h))
            .Concat(definition.GetEvents().Select(h => (EntityHandle)h))
            .Concat(definition.GetFields().Select(h => (EntityHandle)h))
            .Concat(definition.GetNestedTypes().Select(h => (EntityHandle)h));
        foreach (EntityHandle handle in all)
        {
            Member member;
            try
            {
                member = new Member(handle, KindOf(handle), MemberName(handle));
            }
            catch (BadImageFormatException)
            {
                member = new Member(handle, KindOf(handle), null, Problem: "its row in the metadata is damaged");
            }
            yield return member;
        }
    }

    // -------------------------------------------------------------- the names ----

    /// <summary>
    /// The name of a type with those around it. One of more than <paramref name="most"/> characters is null; without a
    /// limit it is never null for its length, and may lack the end.
    /// </summary>
    private string? Build(TypeDefinitionHandle type, int? most, out string why)
    {
        int room = most ?? int.MaxValue;
        var parts = new List<string>();             // from the inside outwards
        why = "";
        try
        {
            while (parts.Count < MaxNesting)
            {
                TypeDefinition definition = _md.GetTypeDefinition(type);
                parts.Add(Read(definition.Name, most ?? Text.MaxLength));
                room -= parts[^1].Length + (parts.Count > 1 ? 1 : 0);
                TypeDefinitionHandle outer = definition.GetDeclaringType();
                string space = outer.IsNil ? Read(definition.Namespace, most ?? Text.MaxLength) : "";
                room -= space.Length + (space.Length != 0 ? 1 : 0);
                if (room < 0)
                {
                    why = "its name is too long";
                    return null;
                }
                if (outer.IsNil)
                {
                    parts.Reverse();
                    string name = string.Join('+', parts);
                    return space.Length == 0 ? name : $"{space}.{name}";
                }
                type = outer;
            }
            why = $"it is nested in itself, or more than {MaxNesting} deep";
        }
        catch (BadImageFormatException e)
        {
            why = $"its name in the metadata is damaged: {Text.Quote(e.Message)}";
        }
        return null;
    }

    /// <summary>A name. Of a longer one only the start, which is still longer than <paramref name="most"/>.</summary>
    private string Read(StringHandle handle, int most)
    {
        const int MostBytes = 3;                    // of UTF-8 for one char
        if (handle.IsNil)
            return "";
        BlobReader bytes = _md.GetBlobReader(handle);
        if (bytes.Length <= most)
            return _md.GetString(handle);
        string start = bytes.ReadUTF8((int)Math.Min(bytes.Length, (long)MostBytes * (most + 2)));
        return start[..Characters.Whole(start, Math.Min(start.Length, most + 1))];
    }

    /// <summary>Which type each property and event belongs to: the metadata only tells the other way round.</summary>
    private Dictionary<EntityHandle, TypeDefinitionHandle> PropertyOwners()
    {
        var owners = new Dictionary<EntityHandle, TypeDefinitionHandle>();
        foreach (TypeDefinitionHandle type in _md.TypeDefinitions)
        {
            TypeDefinition definition = _md.GetTypeDefinition(type);
            foreach (PropertyDefinitionHandle property in definition.GetProperties())
                owners[property] = type;
            foreach (EventDefinitionHandle each in definition.GetEvents())
                owners[each] = type;
        }
        return owners;
    }
}
