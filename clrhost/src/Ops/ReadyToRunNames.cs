using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

/// <summary>What a method in a ReadyToRun image is called.</summary>
internal sealed record ImageMethod(string Type, string Name, string Signature);

/// <summary>
/// The names of methods that the runtime does not know yet, from the metadata. They look as they do later, when the
/// method has run and the debugging DLL names it: <c>System.Collections.Generic.List`1[[System.Byte,
/// System.Private.CoreLib]].Add(Byte)</c>.
/// </summary>
internal sealed class ReadyToRunNames(Session session, ClrRuntime runtime, ClrModule module, ObjectsMetadata metadata)
{
    private const int MaxForwards = 8;

    /// <summary>
    /// The names of a method, by its row in the metadata of the module. Null, and a failure is noted, when they cannot be read.
    /// </summary>
    /// <exception cref="NotSupportedException">It has type arguments of a kind that is not read.</exception>
    public ImageMethod? Describe(ReadyToRunImage image, ImageCode code, int row) => metadata.Ask(reader =>
    {
        if (code.Instance < 0)
            return Describe(reader, row, null, []);
        int at = code.Instance;
        ReadyToRunSignature.Method signature = ReadyToRunSignature.Read(image.Signatures, ref at, new Names(this, reader));
        return Describe(reader, row, signature.Owner, signature.Arguments);
    });

    private ImageMethod Describe(MetadataReader reader, int row, TypeText? owner, TypeText[] arguments)
    {
        MethodDefinition method = reader.GetMethodDefinition(MetadataTokens.MethodDefinitionHandle(row));
        var names = new Names(this, reader);
        TypeText type = owner ?? names.GetTypeFromDefinition(reader, method.GetDeclaringType(), 0);
        string name = names.Text(method.Name) + Names.InBrackets(arguments);
        if (reader.GetBlobReader(method.Signature).Length > ObjectsMetadata.MaxSignature)
            throw new BadImageFormatException("a method with an enormous signature");
        MethodSignature<TypeText> signature = method.DecodeSignature(names, new Scope(type.Arguments, arguments));
        string parameters = Names.Short(string.Join(", ", signature.ParameterTypes.Select(p => p.InSignature)));
        return new ImageMethod(type.Usual, name, Names.Short($"{type.Full}.{name}({parameters})"));
    }

    /// <summary>
    /// The assembly that has a type. A reference often names one that only says where the type is now, as System.Runtime does.
    /// </summary>
    private string AssemblyOf(MetadataReader reader, Names names, TypeReferenceHandle handle)
    {
        TypeReference type = reader.GetTypeReference(handle);
        for (int depth = 0; depth < Names.MaxDepth && type.ResolutionScope.Kind == HandleKind.TypeReference; depth++)
            type = reader.GetTypeReference((TypeReferenceHandle)type.ResolutionScope);
        if (type.ResolutionScope.Kind != HandleKind.AssemblyReference)
            return names.OwnAssembly;
        string assembly = names.Text(reader.GetAssemblyReference((AssemblyReferenceHandle)type.ResolutionScope).Name);
        string space = names.Text(type.Namespace), name = names.Text(type.Name);
        for (int i = 0; i < MaxForwards; i++)
        {
            string from = assembly;
            ClrModule? there = runtime.EnumerateModules().FirstOrDefault(m => string.Equals(SimpleName(m), from, StringComparison.OrdinalIgnoreCase));
            ObjectsMetadata? theirs = there is null ? null : ObjectsMetadata.Read(session, there);
            if (theirs is null && !session.PlacesOf(runtime).IsWhole)
                session.Reader.Miss(Gap.Refused);           // it may be loaded all the same, and lead to another one
            if (theirs?.Ask(r => Forward(r, space, name)) is not string to)
                break;
            assembly = to;
        }
        return assembly;
    }

    private static string? Forward(MetadataReader reader, string space, string name)
    {
        foreach (ExportedTypeHandle handle in reader.ExportedTypes)
        {
            ExportedType type = reader.GetExportedType(handle);
            if (type.Implementation.Kind == HandleKind.AssemblyReference && reader.StringComparer.Equals(type.Name, name)
                && reader.StringComparer.Equals(type.Namespace, space))
                return Names.Text(reader, reader.GetAssemblyReference((AssemblyReferenceHandle)type.Implementation).Name);
        }
        return null;
    }

    private static string SimpleName(ClrModule? module) => Path.GetFileNameWithoutExtension(RuntimeNames.Leaf(module?.Name ?? ""));

    /// <summary>The same where it becomes a part of another name.</summary>
    private static string NeededName(ClrModule? module) =>
        SimpleName(module) is { Length: > 0 } name ? name : throw new BadImageFormatException("a module whose name could not be read");

    /// <summary>The arguments that a signature may refer to by their number.</summary>
    internal sealed record Scope(TypeText[] OfType, TypeText[] OfMethod);

    /// <summary>
    /// A type as it is written in different places.
    /// </summary>
    /// <param name="Usual">As ClrMD does: <c>System.Collections.Generic.List&lt;System.Byte&gt;</c>.</param>
    /// <param name="Full">Before the name of a method: <c>System.Collections.Generic.List`1[[System.Byte, System.Private.CoreLib]]</c>.</param>
    /// <param name="InSignature">As a parameter: <c>System.Collections.Generic.List`1&lt;Byte&gt;</c>.</param>
    /// <param name="Assembly">Where it is defined.</param>
    internal sealed record TypeText(string Usual, string Full, string InSignature, string Assembly)
    {
        public TypeText[] Arguments { get; init; } = [];
    }

    /// <summary>Writes types in all of these ways.</summary>
    internal sealed class Names(ReadyToRunNames owner, MetadataReader reader) : ISignatureTypeProvider<TypeText, Scope>
    {
        public const int MaxDepth = 64;
        private const int MaxArguments = 64, MaxLength = 4096;

        private readonly string _core = NeededName(owner.Runtime.BaseClassLibrary);

        /// <summary>A longer text is cut before another one is made of it; the row that it goes to cuts it again, and says so.</summary>
        public static string Short(string text) => text.Length > MaxLength ? text[..MaxLength] : text;

        public static string Text(MetadataReader reader, StringHandle handle)
        {
            BlobReader bytes = reader.GetBlobReader(handle);
            return bytes.ReadUTF8(Math.Min(bytes.Length, MaxLength));
        }

        public string Text(StringHandle handle) => Text(reader, handle);

        public string OwnAssembly => reader.IsAssembly ? Text(reader.GetAssemblyDefinition().Name) : NeededName(owner.Module);

        public static string InBrackets(IEnumerable<TypeText> arguments)
        {
            string all = string.Join(",", arguments.Select(a => $"[{a.Full}, {a.Assembly}]"));
            return all.Length == 0 ? "" : Short($"[{all}]");
        }

        public TypeText Canon => new(ObjectsNames.Canon, ObjectsNames.Canon, ObjectsNames.Canon, _core);

        public TypeText GetPrimitiveType(PrimitiveTypeCode code)
        {
            string full = $"System.{code}";
            return new TypeText(full, full, code is PrimitiveTypeCode.Object or PrimitiveTypeCode.String ? full : code.ToString(), _core);
        }

        public TypeText GetTypeFromDefinition(MetadataReader _, TypeDefinitionHandle handle, byte rawTypeKind)
        {
            TypeDefinition type = reader.GetTypeDefinition(handle);
            string own = Dotted(type.Namespace, Text(type.Name)), full = Text(type.Name);
            for (int depth = 0; depth < MaxDepth && !type.GetDeclaringType().IsNil; depth++)
            {
                type = reader.GetTypeDefinition(type.GetDeclaringType());
                full = Short($"{Text(type.Name)}+{full}");
            }
            full = type.GetDeclaringType().IsNil ? Dotted(type.Namespace, full) : Deeper(full);
            return new TypeText(full, full, own, OwnAssembly);
        }

        public TypeText GetTypeFromReference(MetadataReader _, TypeReferenceHandle handle, byte rawTypeKind)
        {
            TypeReference type = reader.GetTypeReference(handle);
            string own = Dotted(type.Namespace, Text(type.Name)), full = Text(type.Name);
            for (int depth = 0; depth < MaxDepth && type.ResolutionScope.Kind == HandleKind.TypeReference; depth++)
            {
                type = reader.GetTypeReference((TypeReferenceHandle)type.ResolutionScope);
                full = Short($"{Text(type.Name)}+{full}");
            }
            full = type.ResolutionScope.Kind != HandleKind.TypeReference ? Dotted(type.Namespace, full) : Deeper(full);
            return new TypeText(full, full, own, owner.AssemblyOf(reader, this, handle));
        }

        private string Dotted(StringHandle space, string name) => space.IsNil ? name : Short($"{Text(space)}.{name}");

        /// <summary>For a type inside of more others than are looked at.</summary>
        private static string Deeper(string name) => Short($"...+{name}");

        public TypeText GetTypeFromSpecification(MetadataReader _, Scope scope, TypeSpecificationHandle handle, byte rawTypeKind) =>
            throw new BadImageFormatException("a type that is only a modifier");

        public TypeText GetGenericInstantiation(TypeText generic, ImmutableArray<TypeText> arguments)
        {
            if (arguments.Length > MaxArguments)
                throw new BadImageFormatException("a type with too many arguments");
            return new TypeText(
                Short(ObjectsNames.Close(generic.Usual, arguments.Select(a => a.Usual).ToArray())),
                Short(generic.Full + InBrackets(arguments)),
                Short($"{generic.InSignature}<{string.Join(",", arguments.Select(a => a.InSignature))}>"),
                generic.Assembly) { Arguments = [.. arguments] };
        }

        public TypeText GetGenericTypeParameter(Scope scope, int index) => index < scope.OfType.Length ? scope.OfType[index] : Same($"!{index}");

        public TypeText GetGenericMethodParameter(Scope scope, int index) => index < scope.OfMethod.Length ? scope.OfMethod[index] : Same($"!!{index}");

        private TypeText Same(string text) => new(text, text, text, OwnAssembly);

        public TypeText GetSZArrayType(TypeText element) => With(element, "[]");

        public TypeText GetArrayType(TypeText element, ArrayShape shape) => With(element, $"[{new string(',', Math.Clamp(shape.Rank, 1, 32) - 1)}]");

        public TypeText GetPointerType(TypeText element) => With(element, "*");

        public TypeText GetByReferenceType(TypeText element) => With(element, "&") with { InSignature = Short(element.InSignature + " ByRef") };

        private static TypeText With(TypeText element, string end) =>
            new(Short(element.Usual + end), Short(element.Full + end), Short(element.InSignature + end), element.Assembly);

        public TypeText GetFunctionPointerType(MethodSignature<TypeText> signature) =>
            Same(Short($"{signature.ReturnType.InSignature} ({string.Join(", ", signature.ParameterTypes.Select(p => p.InSignature))})"));

        public TypeText GetModifiedType(TypeText modifier, TypeText unmodified, bool isRequired) => unmodified;

        public TypeText GetPinnedType(TypeText element) => element;
    }

    private ClrRuntime Runtime => runtime;

    private ClrModule Module => module;
}

/// <summary>
/// The signature of a generic method in a ReadyToRun image: flags, the type, the row of the method and its arguments.
/// Types are written as in ECMA-335, II.23.2, with some codes more.
/// </summary>
internal static class ReadyToRunSignature
{
    private const uint HasArguments = 0x04, IsMemberReference = 0x10, HasOwner = 0x40, HasContext = 0x80;
    private const uint Understood = HasArguments | IsMemberReference | HasOwner | HasContext | 0x01 | 0x02;     // the last two: of stubs
    private const int MaxDepth = 32, MaxArguments = 64;

    /// <param name="Owner">Null for a method whose type is not generic.</param>
    /// <param name="IsOfOtherModule">The row is one in another module, or one of a reference.</param>
    internal readonly record struct Method(int Row, ReadyToRunNames.TypeText? Owner, ReadyToRunNames.TypeText[] Arguments, bool IsOfOtherModule);

    public static void Skip(byte[] data, ref int at) => Read(data, ref at, names: null);

    /// <summary>Reads one, and leaves <paramref name="at"/> behind it.</summary>
    /// <param name="names">Null when only its row and its end are wanted.</param>
    public static Method Read(byte[] data, ref int at, ReadyToRunNames.Names? names)
    {
        uint flags = Number(data, ref at);
        if ((flags & ~Understood) != 0)
            throw new InvalidDataException($"a method with the flags 0x{flags:x}");
        if ((flags & HasContext) != 0)
            Number(data, ref at);
        ReadyToRunNames.TypeText? owner = (flags & HasOwner) != 0 ? Type(data, ref at, names, 0) : null;
        int row = checked((int)Number(data, ref at));
        ReadyToRunNames.TypeText[] arguments = (flags & HasArguments) != 0 ? Types(data, ref at, names, 0) : [];
        return new Method(row, owner, arguments, (flags & (HasContext | IsMemberReference)) != 0);
    }

    private static ReadyToRunNames.TypeText[] Types(byte[] data, ref int at, ReadyToRunNames.Names? names, int depth)
    {
        uint count = Number(data, ref at);
        if (count > MaxArguments)
            throw new InvalidDataException($"{count} arguments");
        var types = new ReadyToRunNames.TypeText[names is null ? 0 : count];
        for (int i = 0; i < count; i++)
        {
            if (Type(data, ref at, names, depth) is ReadyToRunNames.TypeText type)
                types[i] = type;
        }
        return types;
    }

    /// <summary>Null without <paramref name="names"/>.</summary>
    private static ReadyToRunNames.TypeText? Type(byte[] data, ref int at, ReadyToRunNames.Names? names, int depth)
    {
        if (depth > MaxDepth)
            throw new InvalidDataException("types without end");
        byte code = data[at++];
        switch (code)
        {
            case <= 0x0E or 0x16 or 0x18 or 0x19 or 0x1C when code != 0:
                return names?.GetPrimitiveType((PrimitiveTypeCode)code);
            case 0x11 or 0x12:                      // a struct, a class
                uint token = Number(data, ref at);
                int row = checked((int)(token >> 2));
                return (token & 3) switch
                {
                    0 => names?.GetTypeFromDefinition(null!, MetadataTokens.TypeDefinitionHandle(row), code),
                    1 => names?.GetTypeFromReference(null!, MetadataTokens.TypeReferenceHandle(row), code),
                    _ => names is null ? null : throw Unnamed(code),
                };
            case 0x15:                              // a generic type with its arguments
                ReadyToRunNames.TypeText? generic = Type(data, ref at, names, depth + 1);
                ReadyToRunNames.TypeText[] arguments = Types(data, ref at, names, depth + 1);
                return names?.GetGenericInstantiation(generic!, [.. arguments]);
            case 0x1D:
                ReadyToRunNames.TypeText? item = Type(data, ref at, names, depth + 1);
                return names?.GetSZArrayType(item!);
            case 0x0F:
                ReadyToRunNames.TypeText? target = Type(data, ref at, names, depth + 1);
                return names?.GetPointerType(target!);
            case 0x14:                              // an array of more dimensions, with their sizes and lower bounds
                ReadyToRunNames.TypeText? element = Type(data, ref at, names, depth + 1);
                int rank = checked((int)Number(data, ref at));
                for (int i = 0; i < 2; i++)
                {
                    for (uint left = Number(data, ref at); left > 0; left--)
                        Number(data, ref at);
                }
                return names?.GetArrayType(element!, new ArrayShape(rank, [], []));
            case 0x3E:                              // any class
                return names?.Canon;
            case 0x13 or 0x1E:                      // a parameter by its number
                Number(data, ref at);
                break;
            case 0x3F:                              // of another module
                Number(data, ref at);
                Type(data, ref at, null, depth + 1);
                break;
            case 0x10 or 0x3D or 0x45:              // by reference, a struct as native code has it, pinned
                Type(data, ref at, null, depth + 1);
                break;
            default:
                throw new InvalidDataException($"a type with the code 0x{code:x}");
        }
        return names is null ? null : throw Unnamed(code);
    }

    private static NotSupportedException Unnamed(byte code) => new($"a type with the code 0x{code:x}");

    /// <summary>A number of 1, 2 or 4 bytes, the highest first.</summary>
    private static uint Number(byte[] data, ref int at)
    {
        uint first = data[at++];
        if ((first & 0x80) == 0)
            return first;
        uint second = data[at++];
        if ((first & 0x40) == 0)
            return (first & 0x3F) << 8 | second;
        if ((first & 0x20) != 0)
            throw new InvalidDataException("a number that is none");
        return (first & 0x1F) << 24 | second << 16 | (uint)data[at++] << 8 | data[at++];
    }
}
