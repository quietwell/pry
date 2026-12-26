using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>What a type is to somebody who wants to read a value of it.</summary>
internal enum ShapeKind
{
    /// <summary>It cannot be told, so nothing of this type may be read.</summary>
    Unknown,
    Primitive,
    Reference,
    Struct,             // enums too, until somebody has looked at the type itself
    Pointer,
}

/// <summary>A type as a signature names it, with the arguments of the generic type around it filled in.</summary>
internal sealed record Signature(ShapeKind Kind, string Name, ClrElementType Element = ClrElementType.Unknown)
{
    /// <summary>The arguments of a generic type: <c>System.Int32</c> of <c>List&lt;System.Int32&gt;</c>.</summary>
    public string[] Arguments { get; init; } = [];

    /// <summary>It was a type parameter, so the name alone says what it is.</summary>
    public bool IsArgument { get; init; }
}

/// <summary>
/// What the metadata of a module says about its types. ClrMD is not enough here: for the field of a type that
/// was never used it says "System.Void", and in a generic type "List&lt;T1&gt;" or "Object". The file has the
/// right names, and says for sure which fields are references.
/// <para>All of it comes from the target and may be made to do harm: every use goes through
/// <see cref="Try{T}"/>, and names are cut where they leave this program.</para>
/// </summary>
internal sealed class ObjectsMetadata
{
    private const int MaxBytes = 128 << 20;
    public const int MaxSignature = 1024;           // a longer one nests types to no purpose but to exhaust the stack
    private const int MaxArguments = 64;             // and levels of types inside of others
    private const int HeaderSize = 0x400;           // where the parts of the metadata are and how many rows they have

    private static readonly ConditionalWeakTable<Session, Dictionary<ulong, ObjectsMetadata>> s_kept = new();
    private static readonly long s_mostKept = (Environment.Is64BitProcess ? 512L : 192L) << 20;

    private readonly MetadataReader _reader;
    private readonly byte[] _bytes;
    private readonly Session _session;
    private readonly GCHandle _pin;
    private Dictionary<string, List<int>>? _tokens;
    private long _doubted;              // the call in which something in it made no sense; 0 for none
    private long _settled;              // until this call nobody has to read it once more: it was still the same in the target

    private unsafe ObjectsMetadata(Session session, byte[] bytes)
    {
        _session = session;
        _bytes = bytes;
        _pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        _reader = new MetadataReader((byte*)_pin.AddrOfPinnedObject(), bytes.Length);
    }

    ~ObjectsMetadata() => _pin.Free();

    /// <summary>Null when the module has none, as one made at run time, or when it cannot be read.</summary>
    public static ObjectsMetadata? Read(Session session, ClrModule module)
    {
        ulong address = module.MetadataAddress, size = module.MetadataLength;
        if (module.IsDynamic || address == 0 || size == 0)
            return null;
        if (size > MaxBytes)
        {
            session.Reader.Miss(Gap.Unsupported);
            return null;
        }
        if (!session.Reader.CanExist(address) || !session.Reader.CanExist(address + size - 1))
        {
            session.Reader.Miss(Gap.Inconsistent);
            return null;
        }
        Dictionary<ulong, ObjectsMetadata> kept = s_kept.GetOrCreateValue(session);
        if (kept.TryGetValue(address, out ObjectsMetadata? known) && !known.IsStillThere(address, size))
        {
            kept.Remove(address);
            known = null;
        }
        // If something in it makes no sense, it may have been read at a bad moment: what is there now is the truth.
        if (known is not null && (known._doubted == 0 || known._doubted == session.Calls || session.Calls < known._settled))
            return known;
        byte[] bytes = new byte[size];
        if (session.Reader.Read(address, bytes) != bytes.Length)
        {
            if (!session.IsStopped)
                session.Reader.MissMetadata();
            return null;
        }
        if (known is not null && bytes.AsSpan().SequenceEqual(known._bytes))
        {
            known._settled = session.Calls + 4;     // for the next question; a program can also unpack its metadata later
            return known;
        }
        try
        {
            var made = new ObjectsMetadata(session, bytes);
            if (kept.Values.Sum(m => (long)m._bytes.Length) + bytes.Length > s_mostKept)
                kept.Clear();
            return kept[address] = made;
        }
        catch (Exception e) when (e is BadImageFormatException or ArgumentException or OverflowException)
        {
            Log.Write($"the metadata at 0x{address:x} is damaged: {e.Message}");
            session.Reader.Miss();
            return null;
        }
    }

    /// <summary>The type of a field; null when the metadata does not say.</summary>
    public Signature? TypeOf(int fieldToken, string[] arguments) => Try(() =>
    {
        FieldDefinition field = _reader.GetFieldDefinition((FieldDefinitionHandle)MetadataTokens.EntityHandle(fieldToken));
        return Decode(field, arguments);
    });

    /// <summary>
    /// The metadata of a module never changes, so it need not come again with every call. But the module can go
    /// and another one take its place: the header and the GUIDs, one of which is new with every build, would tell.
    /// </summary>
    private bool IsStillThere(ulong address, ulong size)
    {
        if (size != (ulong)_bytes.Length)
            return false;
        int guids = _reader.GetHeapMetadataOffset(HeapIndex.Guid), length = _reader.GetHeapSize(HeapIndex.Guid);
        return IsSame(0, Math.Min(HeaderSize, _bytes.Length)) && IsSame(guids, Math.Min(length, HeaderSize));

        bool IsSame(int at, int count)
        {
            byte[] now = new byte[count];
            return _session.Reader.Read(address + (uint)at, now) == count && now.AsSpan().SequenceEqual(_bytes.AsSpan(at, count));
        }
    }

    /// <summary>The types with this name in the form of <see cref="ObjectsNames.OpenKey"/>.</summary>
    public IReadOnlyList<int> Find(string key) => Tokens.GetValueOrDefault(key) ?? [];

    /// <summary>The names of types that begin like this, in the same form.</summary>
    public IEnumerable<string> NamesFrom(string start) => Tokens.Keys.Where(k => k.StartsWith(start, StringComparison.Ordinal));

    private Dictionary<string, List<int>> Tokens => _tokens ??= Try(() =>
    {
        var found = new Dictionary<string, List<int>>();
        foreach (TypeDefinitionHandle handle in _reader.TypeDefinitions)
        {
            string key = NameOf(handle).Replace('+', '.').Replace(" ", "", StringComparison.Ordinal);
            if (!found.TryGetValue(key, out List<int>? tokens))
                found[key] = tokens = [];
            tokens.Add(MetadataTokens.GetToken(handle));
        }
        return found;
    }) ?? new();

    /// <summary>Whether a type is a struct or an enum; "" when it is neither, null when that cannot be told.</summary>
    public string? ValueKind(int typeToken) => TryType(typeToken, () =>
    {
        TypeDefinition type = _reader.GetTypeDefinition((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken));
        string name = type.BaseType.IsNil ? "" : type.BaseType.Kind switch            // an interface, or System.Object
        {
            HandleKind.TypeReference => NameOf((TypeReferenceHandle)type.BaseType),
            HandleKind.TypeDefinition => NameOf((TypeDefinitionHandle)type.BaseType),
            _ => "",
        };
        return name == "System.Enum" ? "enum" : name == "System.ValueType" && NameOf((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken)) != "System.Enum"
            ? "struct" : "";
    });

    /// <summary>What a type is called; null when that cannot be told.</summary>
    public string? NameOf(int typeToken) => TryType(typeToken, () => NameOf((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken)));

    /// <summary>The names of the types whose own name, without namespace, is this one, whatever the case.</summary>
    public IEnumerable<string> Similar(string shortName) => Try(() => _reader.TypeDefinitions
        .Where(h => string.Equals(Plain(_reader.GetString(_reader.GetTypeDefinition(h).Name)), shortName, StringComparison.OrdinalIgnoreCase))
        .Select(h => NameOf(h)).ToList()) ?? [];

    /// <summary>What a type has under a name besides fields: "property", "event", "constant"; null for nothing.</summary>
    public string? OtherMember(int typeToken, string name) => TryType(typeToken, () =>
    {
        TypeDefinition type = _reader.GetTypeDefinition((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken));
        if (type.GetProperties().Any(p => _reader.StringComparer.Equals(_reader.GetPropertyDefinition(p).Name, name)))
            return "property";
        if (type.GetEvents().Any(e => _reader.StringComparer.Equals(_reader.GetEventDefinition(e).Name, name)))
            return "event";
        foreach (FieldDefinitionHandle handle in type.GetFields())
        {
            FieldDefinition field = _reader.GetFieldDefinition(handle);
            if ((field.Attributes & FieldAttributes.Literal) != 0 && _reader.StringComparer.Equals(field.Name, name))
                return "constant";
        }
        return null;
    });

    /// <summary>
    /// Whether a type has a static constructor, also one that the compiler has made for the first values of its
    /// fields. Null when that cannot be read.
    /// </summary>
    public bool? HasStaticConstructor(int typeToken) => TryType(typeToken, () =>
    {
        TypeDefinition type = _reader.GetTypeDefinition((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken));
        return type.GetMethods().Any(m => _reader.StringComparer.Equals(_reader.GetMethodDefinition(m).Name, ".cctor")) ? "yes" : "no";
    }) is string answer ? answer == "yes" : null;

    /// <summary>The names and values of an enum, in the order of the file.</summary>
    public IReadOnlyList<(string Name, ulong Value)>? EnumNames(int typeToken) => TryType(typeToken, () =>
    {
        TypeDefinition type = _reader.GetTypeDefinition((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken));
        var names = new List<(string, ulong)>();
        foreach (FieldDefinitionHandle handle in type.GetFields())
        {
            FieldDefinition field = _reader.GetFieldDefinition(handle);
            if ((field.Attributes & FieldAttributes.Literal) == 0 || field.GetDefaultValue().IsNil)
                continue;
            Constant constant = _reader.GetConstant(field.GetDefaultValue());
            BlobReader blob = _reader.GetBlobReader(constant.Value);
            ulong value = constant.TypeCode switch
            {
                ConstantTypeCode.SByte => (ulong)blob.ReadSByte(),
                ConstantTypeCode.Int16 => (ulong)blob.ReadInt16(),
                ConstantTypeCode.Int32 => (ulong)blob.ReadInt32(),
                ConstantTypeCode.Int64 => (ulong)blob.ReadInt64(),
                ConstantTypeCode.Byte or ConstantTypeCode.Boolean => blob.ReadByte(),
                ConstantTypeCode.UInt16 or ConstantTypeCode.Char => blob.ReadUInt16(),
                ConstantTypeCode.UInt32 => blob.ReadUInt32(),
                ConstantTypeCode.UInt64 => blob.ReadUInt64(),
                _ => throw new BadImageFormatException("an enum with a constant that is no whole number"),
            };
            names.Add((_reader.GetString(field.Name), value));
        }
        return names;
    });

    /// <summary>Whether [Flags] or the like is on a type.</summary>
    public bool HasAttribute(int typeToken, string name) => TryType(typeToken, () =>
    {
        TypeDefinition type = _reader.GetTypeDefinition((TypeDefinitionHandle)MetadataTokens.EntityHandle(typeToken));
        foreach (CustomAttributeHandle handle in type.GetCustomAttributes())
        {
            EntityHandle made = _reader.GetCustomAttribute(handle).Constructor;
            EntityHandle owner = made.Kind switch
            {
                HandleKind.MemberReference => _reader.GetMemberReference((MemberReferenceHandle)made).Parent,
                HandleKind.MethodDefinition => _reader.GetMethodDefinition((MethodDefinitionHandle)made).GetDeclaringType(),
                _ => default,
            };
            StringHandle found = owner.Kind switch
            {
                HandleKind.TypeReference => _reader.GetTypeReference((TypeReferenceHandle)owner).Name,
                HandleKind.TypeDefinition => _reader.GetTypeDefinition((TypeDefinitionHandle)owner).Name,
                _ => default,
            };
            if (!found.IsNil && _reader.StringComparer.Equals(found, name))
                return "yes";
        }
        return null;
    }) is not null;

    /// <summary>The name of a method, without its type and its parameters.</summary>
    public string? MethodName(int token) => Try(() => _reader.GetString(_reader.GetMethodDefinition((MethodDefinitionHandle)MetadataTokens.EntityHandle(token)).Name));

    /// <summary>For questions that only one place has. Null, and a failure is noted, when the metadata is damaged.</summary>
    public T? Ask<T>(Func<MetadataReader, T?> question) where T : class => Try(() => question(_reader));

    /// <summary>
    /// Notes that something in here makes no sense, or cannot be used, so that the next call reads it again. Without that one
    /// bad moment would last as long as the session: only the header is compared in each call.
    /// </summary>
    public void Doubt() => _doubted = _session.Calls;

    // -------------------------------------------------------------- inside ----

    /// <summary>An array has no row among the types. That is no damage: there is nothing to say about it.</summary>
    private T? TryType<T>(int typeToken, Func<T?> read) where T : class => (typeToken & 0xFF_FFFF) == 0 ? null : Try(read);

    private T? Try<T>(Func<T?> read) where T : class
    {
        try
        {
            return read();
        }
        catch (Exception e) when (e is BadImageFormatException or ArgumentException or InvalidCastException
                                    or OverflowException or IndexOutOfRangeException or InvalidOperationException)
        {
            Log.Write($"damaged metadata: {e.Message}");
            Doubt();
            _session.Reader.Miss();
            return null;
        }
        finally
        {
            GC.KeepAlive(this);         // the reader points into the pinned bytes
        }
    }

    private Signature? Decode(FieldDefinition field, string[] arguments)
    {
        if (_reader.GetBlobReader(field.Signature).Length > MaxSignature)
            throw new BadImageFormatException("a field with an enormous signature");
        return field.DecodeSignature(new Names(this), arguments);
    }

    /// <param name="isPart">It becomes a part of a longer name, in which a comma for example has a meaning.</param>
    private string NameOf(TypeDefinitionHandle handle, bool isPart = false)
    {
        TypeDefinition type = _reader.GetTypeDefinition(handle);
        string name = Text(type.Name, isPart);
        for (int depth = 0; !type.GetDeclaringType().IsNil; depth++)
        {
            if (depth == MaxArguments)
                return $"...+{name}";               // no type is called so
            type = _reader.GetTypeDefinition(type.GetDeclaringType());
            name = $"{Text(type.Name, isPart)}+{name}";
        }
        return type.Namespace.IsNil ? name : $"{Text(type.Namespace, isPart)}.{name}";
    }

    private string NameOf(TypeReferenceHandle handle, bool isPart = false)
    {
        TypeReference type = _reader.GetTypeReference(handle);
        string name = Text(type.Name, isPart);
        for (int depth = 0; type.ResolutionScope.Kind == HandleKind.TypeReference; depth++)
        {
            if (depth == MaxArguments)
                return $"...+{name}";
            type = _reader.GetTypeReference((TypeReferenceHandle)type.ResolutionScope);
            name = $"{Text(type.Name, isPart)}+{name}";
        }
        return type.Namespace.IsNil ? name : $"{Text(type.Namespace, isPart)}.{name}";
    }

    private string Text(StringHandle handle, bool isPart) => isPart ? ObjectsNames.Escape(_reader.GetString(handle)) : _reader.GetString(handle);

    private static string Plain(string name) => name.IndexOf('`') is > 0 and int at ? name[..at] : name;

    /// <summary>Writes types as ClrMD does.</summary>
    private sealed class Names(ObjectsMetadata owner) : ISignatureTypeProvider<Signature, string[]>
    {
        public Signature GetPrimitiveType(PrimitiveTypeCode code) =>
            ObjectsNames.Primitives.TryGetValue($"System.{code}", out ClrElementType element) ? new Signature(ShapeKind.Primitive, $"System.{code}", element)
            : code switch
            {
                PrimitiveTypeCode.String => new Signature(ShapeKind.Reference, "System.String", ClrElementType.String),
                PrimitiveTypeCode.Object => new Signature(ShapeKind.Reference, "System.Object", ClrElementType.Object),
                PrimitiveTypeCode.TypedReference => new Signature(ShapeKind.Unknown, "System.TypedReference"),
                PrimitiveTypeCode.Void => new Signature(ShapeKind.Unknown, "System.Void"),
                _ => throw new BadImageFormatException($"a type with the code {code}"),
            };

        public Signature GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) =>
            Named(owner.NameOf(handle, isPart: true), rawTypeKind);

        public Signature GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) =>
            Named(owner.NameOf(handle, isPart: true), rawTypeKind);

        public Signature GetTypeFromSpecification(MetadataReader reader, string[] arguments, TypeSpecificationHandle handle, byte rawTypeKind) =>
            new(ShapeKind.Unknown, "?");                        // only a modifier can be given in this way

        public Signature GetGenericInstantiation(Signature generic, ImmutableArray<Signature> arguments)
        {
            if (arguments.Length > MaxArguments)
                throw new BadImageFormatException("a type with too many arguments");
            string[] names = arguments.Select(a => a.Name).ToArray();
            return generic with
            {
                Name = ObjectsNames.Close(generic.Name, names),
                Arguments = names,
            };
        }

        public Signature GetGenericTypeParameter(string[] arguments, int index) => index < arguments.Length
            ? new Signature(ShapeKind.Unknown, arguments[index]) { IsArgument = true }
            : new Signature(ShapeKind.Unknown, $"!{index}") { IsArgument = true };

        public Signature GetGenericMethodParameter(string[] arguments, int index) => new(ShapeKind.Unknown, $"!!{index}");

        public Signature GetSZArrayType(Signature element) => new(ShapeKind.Reference, element.Name + "[]", ClrElementType.SZArray);

        public Signature GetArrayType(Signature element, ArrayShape shape) =>
            new(ShapeKind.Reference, $"{element.Name}[{new string(',', Math.Clamp(shape.Rank, 1, 32) - 1)}]", ClrElementType.Array);

        public Signature GetPointerType(Signature element) => new(ShapeKind.Pointer, element.Name + "*", ClrElementType.Pointer);

        public Signature GetByReferenceType(Signature element) => new(ShapeKind.Pointer, element.Name + "&", ClrElementType.ByRef);

        public Signature GetFunctionPointerType(MethodSignature<Signature> signature) =>
            new(ShapeKind.Pointer, "delegate*", ClrElementType.FunctionPointer);

        public Signature GetModifiedType(Signature modifier, Signature unmodified, bool isRequired) => unmodified;

        public Signature GetPinnedType(Signature element) => element;

        private static Signature Named(string name, byte rawTypeKind) => rawTypeKind switch
        {
            (byte)SignatureTypeKind.ValueType => new Signature(ShapeKind.Struct, name, ClrElementType.Struct),
            (byte)SignatureTypeKind.Class => new Signature(ShapeKind.Reference, name, ClrElementType.Class),
            _ => new Signature(ShapeKind.Unknown, name),        // a modifier, like that of a volatile field
        };
    }
}

/// <summary>How types are written, by ClrMD, by .NET and by people.</summary>
internal static class ObjectsNames
{
    public const string Canon = "System.__Canon";

    private const int MaxLength = 4096;         // a longer name is compared as it is
    private const string Special = ",+&*[]\\";  // the runtime writes a backslash before those that belong to a name itself

    /// <summary>The types that .NET itself has as numbers and the like.</summary>
    public static readonly IReadOnlyDictionary<string, ClrElementType> Primitives = new Dictionary<string, ClrElementType>
    {
        ["System.Boolean"] = ClrElementType.Boolean, ["System.Char"] = ClrElementType.Char,
        ["System.SByte"] = ClrElementType.Int8, ["System.Byte"] = ClrElementType.UInt8,
        ["System.Int16"] = ClrElementType.Int16, ["System.UInt16"] = ClrElementType.UInt16,
        ["System.Int32"] = ClrElementType.Int32, ["System.UInt32"] = ClrElementType.UInt32,
        ["System.Int64"] = ClrElementType.Int64, ["System.UInt64"] = ClrElementType.UInt64,
        ["System.Single"] = ClrElementType.Float, ["System.Double"] = ClrElementType.Double,
        ["System.IntPtr"] = ClrElementType.NativeInt, ["System.UIntPtr"] = ClrElementType.NativeUInt,
    };

    private static readonly Dictionary<string, string> s_keywords = new()
    {
        ["bool"] = "System.Boolean", ["byte"] = "System.Byte", ["sbyte"] = "System.SByte", ["char"] = "System.Char",
        ["short"] = "System.Int16", ["ushort"] = "System.UInt16", ["int"] = "System.Int32", ["uint"] = "System.UInt32",
        ["long"] = "System.Int64", ["ulong"] = "System.UInt64", ["float"] = "System.Single", ["double"] = "System.Double",
        ["decimal"] = "System.Decimal", ["string"] = "System.String", ["object"] = "System.Object",
        ["nint"] = "System.IntPtr", ["nuint"] = "System.UIntPtr",
    };

    /// <summary><c>Outer`1+Nested`1</c> with two arguments becomes <c>Outer&lt;A&gt;+Nested&lt;B&gt;</c>.</summary>
    public static string Close(string name, IReadOnlyList<string> arguments)
    {
        if (!name.Contains('`'))
            return name;
        var text = new StringBuilder();
        int used = 0;
        foreach (string part in name.Split('+'))
        {
            if (text.Length != 0)
                text.Append('+');
            int tick = part.LastIndexOf('`');
            if (tick < 0 || !int.TryParse(part.AsSpan(tick + 1), out int count) || count < 1 || count > arguments.Count - used)
            {
                text.Append(part);
                continue;
            }
            text.Append(part, 0, tick).Append('<').AppendJoin(", ", arguments.Skip(used).Take(count)).Append('>');
            used += count;
        }
        return text.ToString();
    }

    /// <summary>The arguments of a type, those of the types around it first: A and B of <c>Outer&lt;A&gt;+Nested&lt;B&gt;</c>.</summary>
    public static string[] ArgumentsOf(string? name)
    {
        var found = new List<string>();
        if (name is null || !name.Contains('<') || name.EndsWith(']'))
            return [];
        int depth = 0, start = 0, bounds = 0;
        for (int i = 0; i < name.Length; i++)
        {
            switch (name[i])
            {
                case '\\':
                    i++;
                    break;
                case '[' when depth > 0:
                    bounds++;               // the commas of int[,] separate nothing
                    break;
                case ']' when bounds > 0:
                    bounds--;
                    break;
                case '<' when i > 0 && name[i - 1] is not ('.' or '+') || depth > 0:
                    if (depth++ == 0)
                        start = i + 1;
                    break;
                case '<':
                    i = name.IndexOf('>', i) is >= 0 and int end ? end : name.Length;       // a name the compiler made, like <>c
                    break;
                case ',' when depth == 1 && bounds == 0:
                    found.Add(name[start..i].Trim());
                    start = i + 1;
                    break;
                case '>' when depth > 0:
                    if (--depth == 0)
                        found.Add(name[start..i].Trim());
                    break;
            }
        }
        return depth == 0 ? found.ToArray() : [];
    }

    /// <summary>
    /// A form in which names are compared: without spaces, a dot before a nested type, and C#'s own words for
    /// types replaced. A name in the style of reflection, <c>Box`1[[System.Int32, mscorlib]]</c>, becomes the usual one.
    /// </summary>
    public static string Key(string name)
    {
        if (name.Length > MaxLength)
            return name;
        name = FromReflection(name);
        var key = new StringBuilder(name.Length);
        int word = 0, depth = 0;
        void EndWord()
        {
            string text = key.ToString(word, key.Length - word);
            if (s_keywords.TryGetValue(text, out string? full))
                key.Remove(word, text.Length).Append(full);
        }
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            if (c is ' ')
                continue;
            if (c is '\\' && i + 1 < name.Length && Special.Contains(name[i + 1]))
            {
                // Metadata, and most people, have the name without a backslash. Only between arguments it is needed.
                if (name[++i] is ',' && depth > 0)
                    key.Append('\\');
                key.Append(name[i] is '+' ? '.' : name[i]);
                continue;
            }
            depth += c is '<' ? 1 : c is '>' ? -1 : 0;
            if (c is '<' or '>' or ',' or '[' or ']' or '*')
            {
                EndWord();
                key.Append(c);
                word = key.Length;
            }
            else
            {
                key.Append(c is '+' ? '.' : c);
            }
        }
        EndWord();
        return key.ToString();
    }

    /// <summary>The key of the generic type itself: <c>Outer`1.Nested`1</c> of <c>Outer&lt;A&gt;+Nested&lt;B&gt;</c>.</summary>
    public static string OpenKey(string key)
    {
        if (!key.Contains('<'))
            return key;
        var open = new StringBuilder();
        int depth = 0, count = 0, bounds = 0;
        for (int i = 0; i < key.Length; i++)
        {
            char c = key[i];
            if (depth > 0 && c is '[' or ']')
                bounds += c is '[' ? 1 : -1;
            if (c == '<' && (depth > 0 || (i > 0 && key[i - 1] != '.')))
            {
                if (depth++ == 0)
                    count = 1;
            }
            else if (c == '>' && depth > 0)
            {
                if (--depth == 0)
                    open.Append('`').Append(count);
            }
            else if (depth == 0)
            {
                open.Append(c);
            }
            else if (c == ',' && depth == 1 && bounds == 0 && key[i - 1] != '\\')
            {
                count++;
            }
        }
        return open.ToString();
    }

    /// <summary>A part of a name as the runtime writes it.</summary>
    public static string Escape(string part) => part.AsSpan().IndexOfAny(Special) < 0 ? part
        : string.Concat(part.Select(c => Special.Contains(c) ? "\\" + c : c.ToString()));

    /// <summary>
    /// Whether somebody who has written this, as a key, means the type with this name: the same one, or any that was
    /// made of the generic one that is meant with <c>Box`1</c>.
    /// </summary>
    public static bool IsMeant(string key, string? runtimes)
    {
        if (runtimes is null)
            return false;
        string own = Key(runtimes);
        return own == key || (key.Contains('`') && !key.Contains('<') && OpenKey(own) == key);
    }

    /// <summary>
    /// Whether the runtime's name of a type means this one. It has System.__Canon where the code is the same for
    /// all references; that is no struct, whose fields would be somewhere else.
    /// </summary>
    public static bool AreEqual(string? runtimes, string? name, Func<string, bool> isReference)
    {
        if (runtimes is null || name is null)
            return false;
        string a = Key(runtimes), b = Key(name);
        if (a == b)
            return true;
        if (!a.Contains(Canon, StringComparison.Ordinal))
            return false;
        if (a == Canon)
            return isReference(name);
        string[] left = ArgumentsOf(a), right = ArgumentsOf(b);
        return OpenKey(a) == OpenKey(b) && left.Length == right.Length && left.Length > 0
            && left.Zip(right).All(p => AreEqual(p.First, p.Second, isReference));
    }

    private static string FromReflection(string name)
    {
        int list = name.IndexOf("[[", StringComparison.Ordinal);
        if (list < 0 || !name[..list].Contains('`'))
            return name;
        var arguments = new List<string>();
        int depth = 0, start = 0, comma = -1, end = -1;
        for (int i = list; i < name.Length && end < 0; i++)
        {
            switch (name[i])
            {
                case '[':
                    if (++depth == 2)
                        (start, comma) = (i + 1, -1);
                    break;
                case ',' when depth == 2 && comma < 0:
                    comma = i;
                    break;
                case ']':
                    if (depth-- == 2)
                        arguments.Add(FromReflection(name[start..(comma < 0 ? i : comma)].Trim()));
                    else if (depth == 0)
                        end = i;
                    break;
            }
        }
        return end < 0 ? name : Close(name[..list], arguments) + name[(end + 1)..];
    }
}
