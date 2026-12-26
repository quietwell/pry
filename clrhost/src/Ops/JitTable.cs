using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.Json;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost.Ops;

internal enum JitKind
{
    Jitted,
    ReadyToRun,
    Ngen,
}

/// <summary>
/// The methods and their code, as lists that name nothing twice. They leave as JSON, compressed with zlib, as
/// base64, because there can be hundreds of thousands:
/// <list type="bullet">
/// <item><c>types</c>: names of types.</item>
/// <item><c>methods</c>: method descriptor, module, token, type (an index), name, the rest of the signature, 1 if made
/// at run time, start of the code that it uses now, the whole signature where it does not start with type and name, as
/// for generic types. What could not be read is null, and the index is -1.</item>
/// <item><c>bodies</c>: method (an index), start, size, start and size of the rarely used part, kind (see
/// <see cref="JitKind"/>), tier (the number that the runtime gives it, or null).</item>
/// </list>
/// </summary>
internal sealed class JitTable(Session session)
{
    private const int MaxPacked = 10 << 20;         // as base64 it is a third more, and a RESULT holds 16 MiB
    private const int MaxTiers = 64;
    private const int MaxBodies = 2_000_000;

    private sealed class Method(ulong methodDesc, JitKind kind, ClrModule? image)
    {
        public ulong MethodDesc => methodDesc;

        public JitKind Kind => kind;

        /// <summary>The module of the precompiled code. Another one can own the method, as for generic types.</summary>
        public ClrModule? Image => image;

        public JitMethodData Data { get; set; }

        public int Type { get; set; } = -1;

        public string? Name { get; set; }

        public string? Rest { get; set; }

        public string? Signature { get; set; }
    }

    private readonly record struct Body(int Method, JitCode Code, JitKind Kind);

    private readonly List<Method> _methods = [];
    private readonly Dictionary<ulong, int> _methodIndex = new();
    private readonly List<Body> _bodies = [];
    private readonly HashSet<(ulong Method, ulong Start)> _known = new();
    private readonly Dictionary<ulong, uint> _tiers = new();
    private readonly List<string> _types = [];
    private readonly Dictionary<string, int> _typeIndex = new();

    public int Methods => _methods.Count;

    public int Bodies => _bodies.Count;

    /// <summary>False when the table is full or the code was read after a stop, and may be wrong.</summary>
    public bool Add(JitCode code, JitKind kind, ClrModule? image)
    {
        if (session.IsStopped)
            return false;
        if (_bodies.Count == MaxBodies)
        {
            session.Reader.Miss(Gap.Cut);
            return false;
        }
        if (!_known.Add((code.MethodDesc, code.Start)))
            return true;                            // several domains can share an image
        if (!_methodIndex.TryGetValue(code.MethodDesc, out int method))
        {
            _methodIndex[code.MethodDesc] = method = _methods.Count;
            _methods.Add(new Method(code.MethodDesc, kind, image));
        }
        _bodies.Add(new Body(method, code, kind));
        return true;
    }

    /// <summary>Finds out what tells the methods apart, and how their code was made. False if one stays unknown.</summary>
    public bool Identify(JitDac dac)
    {
        var versions = new JitTier[MaxTiers];
        bool isWhole = true;
        foreach (Method method in _methods)
        {
            if (session.IsStopped)
                return false;
            long failures = session.Reader.Failures;
            bool isKnown = dac.TryGetMethod(method.MethodDesc, out JitMethodData data) && !session.IsStopped;
            if (isKnown)
                method.Data = data;
            // An NGEN image has methods that no program can call, because their type cannot be made.
            else if (method.Kind == JitKind.Ngen && !session.IsStopped)
                method.Data = new JitMethodData(method.Image!.Address, 0, 0, false, 0);
            else
            {
                isWhole = false;
                session.Reader.MissUnlessExplained(failures);
            }
            if (!isKnown || !dac.TryGetTiers(method.MethodDesc, versions, out int count) || session.IsStopped)
                continue;
            foreach (JitTier version in versions.AsSpan(0, count))
                _tiers[version.Code] = version.Tier;
        }
        return isWhole;
    }

    public void GiveNames(ClrRuntime runtime)
    {
        foreach (Method method in _methods)
        {
            if (session.IsStopped)
                return;
            session.AttemptOne(() => GiveName(runtime, method));
        }
    }

    private void GiveName(ClrRuntime runtime, Method method)
    {
        long failures = session.Reader.Failures;
        ClrMethod? found = runtime.GetMethodByHandle(method.MethodDesc);
        string? signature = found?.Signature;
        // The debugging DLL says "program.exe!Unknown" when it cannot name a method. Stubs of the runtime have no
        // parameters behind their name; other methods lack them when they could not be read.
        bool isMade = (method.Data.Token & 0xFFFFFF) == 0;
        int end = signature is null ? -1 : signature.IndexOf('(');
        if (end < 0 && isMade && signature is not null && !signature.Contains('!') && session.Reader.Failures == failures)
            end = signature.Length;
        if (session.IsStopped)
            return;
        if (end < 0)
        {
            // Nor has a method of an NGEN image a name while the program has not made its type.
            if (method.Kind != JitKind.Ngen && session.Reader.Failures == failures)
            {
                if (found is null)
                    session.Reader.Miss();
                else
                    session.MissName(found.Type.Module);
            }
            return;
        }

        string? type, name;
        if (isMade)
        {
            // made at run time, by the program or the runtime itself: the type is only a word before the name
            int dot = signature!.LastIndexOf('.', end - 1);
            (type, name) = (dot > 0 ? signature[..dot] : null, signature[(dot + 1)..end]);
        }
        else
        {
            (type, name) = (session.NameOf(found!.Type), session.NameOf(found));
        }
        if (session.IsStopped)
            return;
        string start = type is null ? name ?? "" : $"{type}.{name}";
        method.Type = type is null ? -1 : IndexOf(Text.Cut(type));
        method.Name = Text.Cut(name ?? "");
        if (signature!.StartsWith(start, StringComparison.Ordinal))
            method.Rest = Text.Cut(signature[start.Length..]);
        else
            method.Signature = Text.Cut(signature);
    }

    private int IndexOf(string type)
    {
        if (!_typeIndex.TryGetValue(type, out int index))
        {
            _typeIndex[type] = index = _types.Count;
            _types.Add(type);
        }
        return index;
    }

    // ---------------------------------------------------------------- packing ----

    /// <param name="leftOut">How many bodies did not fit into the answer.</param>
    public string Pack(out int leftOut)
    {
        int count = _bodies.Count;
        byte[] packed = Pack(count);
        while (packed.Length > MaxPacked)
        {
            count = (int)(count * 0.9 * MaxPacked / packed.Length);
            packed = Pack(count);
        }
        leftOut = _bodies.Count - count;
        if (leftOut != 0)
            session.Reader.Miss(Gap.Cut);
        return Convert.ToBase64String(packed);
    }

    /// <summary>The first bodies; methods come in the same order, so only those that they need go along.</summary>
    private byte[] Pack(int count)
    {
        int methods = count == 0 ? 0 : _bodies.Take(count).Max(b => b.Method) + 1;
        var buffer = new MemoryStream();
        using (var zlib = new ZLibStream(buffer, CompressionLevel.Optimal))
        {
            JsonSerializer.Serialize(zlib, new
            {
                types = _types,
                methods = _methods.Take(methods).Select(Write),
                bodies = _bodies.Take(count).Select(Write),
            }, Json.Options);
        }
        return buffer.ToArray();
    }

    private static object?[] Write(Method method) =>
    [
        Text.Hex(method.MethodDesc), method.Data.Module != 0 ? Text.Hex(method.Data.Module) : null, method.Data.Token, method.Type,
        method.Name, method.Rest, method.Data.IsDynamic ? 1 : 0, method.Data.CurrentCode != 0 ? Text.Hex(method.Data.CurrentCode) : null,
        method.Signature,
    ];

    private object?[] Write(Body body) =>
    [
        body.Method, Text.Hex(body.Code.Start), body.Code.Size, body.Code.ColdSize != 0 ? Text.Hex(body.Code.ColdStart) : null, body.Code.ColdSize,
        (int)body.Kind, _tiers.TryGetValue(body.Code.Start, out uint tier) ? tier : null,
    ];
}
