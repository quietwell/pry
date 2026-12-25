using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Text.Json;
using System.Threading;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// Tests that keep the PC busy and have limits of time. They run by themselves after all others, so that neither
/// disturbs the other.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class Alone
{
    public const string Name = "alone";
}

/// <summary>
/// Assemblies that were made to break a decompiler. The helper runs as a process of its own, because some of them end it.
/// That is allowed; a wait without end is not.
/// </summary>
[Collection(Alone.Name)]
public sealed class AssemblyHostileTests : IDisposable
{
    private const int LimitMs = 3000;
    private const int WaitMs = 20_000;

    private readonly string _folder = Directory.CreateTempSubdirectory("pry-hostile-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static (byte[], object) Method(byte[] il, int locals = 0, Action<ExceptionRegionEncoder>? regions = null, int regionCount = 0)
    {
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        MethodDefinitionHandle method = sample.Method("M", il, locals, regions, regionCount);
        return (sample.Build(), new { token = MetadataTokens.GetToken(method) });
    }

    /// <summary>x + 1 + 1 + ...</summary>
    private static (byte[], object) Sum(int count) => Method(AssemblySample.Repeat([0x02], [0x17, 0x58], count, [0x2A]));

    /// <summary>if (x) ...; many times, forwards or backwards.</summary>
    private static (byte[], object) Branches(int count, bool isBack) =>
        Method(AssemblySample.Repeat([], isBack ? [0x02, 0x2D, 0xFD] : [0x02, 0x2D, 0x02, 0x17, 0x26], count, [0x02, 0x2A]));

    private static (byte[], object) Switch(int count) => Method(
        [0x02, 0x45, .. BitConverter.GetBytes(count), .. Enumerable.Range(0, count).SelectMany(i => BitConverter.GetBytes(i % 3)), 0, 0, 0, 0x02, 0x2A]);

    private static (byte[], object) Noise(int seed)
    {
        byte[] il = new byte[2000];
        new Random(seed).NextBytes(il);
        return Method(il);
    }

    /// <summary>try { try { ... } finally { } } finally { }</summary>
    private static (byte[], object) Tries(int depth)
    {
        byte[] il = AssemblySample.Repeat(new byte[depth], [0xDE, 0x00, 0xDC], depth, [0x02, 0x2A]);
        return Method(il, 0, regions =>
        {
            for (int i = 0; i < depth; i++)
            {
                int start = depth - 1 - i, end = depth + 3 * i + 2;
                regions.AddFinally(start, end - start, end, 1);
            }
        }, depth);
    }

    private static (byte[], object) NestedTypes(int depth)
    {
        var sample = new AssemblySample();
        TypeDefinitionHandle top = sample.Type("N", "T0", sample.Object), outer = top;
        for (int i = 1; i < depth; i++)
        {
            TypeDefinitionHandle inner = sample.Type("", $"T{i}", sample.Object, TypeAttributes.NestedPublic);
            sample.Metadata.AddNestedType(inner, outer);
            outer = inner;
        }
        return (sample.Build(), new { token = MetadataTokens.GetToken(top) });
    }

    /// <summary>int M(int********...)</summary>
    private static (byte[], object) Pointers(int depth)
    {
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        MethodDefinitionHandle method = sample.Method("M", [0x16, 0x2A], signature: sample.Metadata.GetOrAddBlob(
            (byte[])[0, 1, 8, .. Enumerable.Repeat((byte)0x0F, depth), 8]));
        return (sample.Build(), new { token = MetadataTokens.GetToken(method) });
    }

    /// <summary>class A : B, class B : A</summary>
    private static (byte[], object) OwnBase()
    {
        var sample = new AssemblySample();
        TypeDefinitionHandle first = sample.Type("N", "A", MetadataTokens.TypeDefinitionHandle(3));
        sample.Method("M", [0x02, 0x2A]);
        sample.Type("N", "B", first);
        return (sample.Build(), new { type = "N.A" });
    }

    /// <summary>A base type whose signature names itself.</summary>
    private static (byte[], object) OwnSignature()
    {
        var sample = new AssemblySample();
        TypeSpecificationHandle own = sample.Metadata.AddTypeSpecification(sample.Metadata.GetOrAddBlob(new byte[] { 0x12, 1 << 2 | 2 }));
        sample.Type("N", "S", own);
        return (sample.Build(), new { type = "N.S" });
    }

    /// <summary>class C&lt;T> : B&lt;C&lt;C&lt;T>>>, which grows with every look at its base.</summary>
    private static (byte[], object) GrowingBase()
    {
        var sample = new AssemblySample();
        StringHandle name = sample.Metadata.GetOrAddString("T");
        TypeDefinitionHandle parent = sample.Type("N", "B`1", sample.Object);
        TypeSpecificationHandle growing = sample.Metadata.AddTypeSpecification(sample.Metadata.GetOrAddBlob(
            new byte[] { 0x15, 0x12, 2 << 2, 1, 0x15, 0x12, 3 << 2, 1, 0x15, 0x12, 3 << 2, 1, 0x13, 0 }));
        TypeDefinitionHandle type = sample.Type("N", "C`1", growing);
        sample.Metadata.AddGenericParameter(parent, 0, name, 0);
        sample.Metadata.AddGenericParameter(type, 0, name, 0);
        return (sample.Build(), new { type = "N.C`1" });
    }

    private static (byte[], object) LongText(int length)
    {
        var sample = new AssemblySample();
        sample.Type("N", new string('n', length), sample.Object);
        int text = MetadataTokens.GetToken(sample.Metadata.GetOrAddUserString(new string('x', length)));
        MethodDefinitionHandle method = sample.Method("M", [0x72, .. BitConverter.GetBytes(text), 0x26, 0x02, 0x2A]);
        return (sample.Build(), new { token = MetadataTokens.GetToken(method) });
    }

    // "text": the whole text. "answer": the text, or that there was no time for it. "end": the helper ends itself, and says
    // why. "any": one of these. "late": it does not stop when it should, so pry has to end it, as it does with every
    // helper that is late.
    private static Dictionary<string, (Func<(byte[], object)> Make, string Outcome)> Samples { get; } = new()
    {
        ["a deep expression"] = (() => Sum(10_000), "text"),
        ["a far too deep expression"] = (() => Sum(100_000), "any"),
        ["branches forwards"] = (() => Branches(20_000, isBack: false), "answer"),
        ["branches backwards"] = (() => Branches(20_000, isBack: true), "answer"),
        ["a huge switch"] = (() => Switch(50_000), "answer"),
        ["many locals"] = (() => Method([0x02, 0x2A], locals: 60_000), "text"),
        ["noise 1"] = (() => Noise(1), "answer"),
        ["noise 2"] = (() => Noise(2), "answer"),
        ["noise 3"] = (() => Noise(3), "answer"),
        ["nested try blocks"] = (() => Tries(5000), "answer"),
        ["nested types"] = (() => NestedTypes(1000), "answer"),
        ["far too many nested types"] = (() => NestedTypes(20_000), "late"),
        ["pointers to pointers"] = (() => Pointers(1000), "text"),
        ["far too many pointers"] = (() => Pointers(1_000_000), "end"),
        ["a type that is its own base"] = (OwnBase, "text"),
        ["a signature in itself"] = (OwnSignature, "end"),
        ["a base type that grows"] = (GrowingBase, "text"),
        ["a long name and a long string"] = (() => LongText(3_000_000), "answer"),
    };

    public static TheoryData<string> Names { get; } = new(Samples.Keys);

    /// <summary>Work that ends at any time is not taken for a stack that is used up; that would end these tests.</summary>
    [Fact]
    public void The_end_of_the_work_is_not_an_overflow()
    {
        int done = 0;
        for (int i = 0; i < 400; i++)
            DeepThread.Run("test", () => { Thread.Sleep(i % 40); Interlocked.Increment(ref done); }, () => { });
        Assert.Equal(400, done);
    }

    [Theory]
    [MemberData(nameof(Names))]
    public void Nothing_waits_without_end(string name)
    {
        ((byte[] file, object what), string outcome) = (Samples[name].Make(), Samples[name].Outcome);
        string path = Path.Combine(_folder, "a.bin");
        File.WriteAllBytes(path, file);
        Dictionary<string, object> args = new() { ["file"] = path, ["max_ms"] = LimitMs };
        foreach (PropertyInfo property in what.GetType().GetProperties())
            args[property.Name] = property.GetValue(what)!;

        using var helper = new HelperProcess();
        JsonElement? answer = helper.Call("decompile", args, outcome == "late" ? 2 * LimitMs : WaitMs);

        string got = answer is not JsonElement said ? helper.IsLate ? "late" : "end"
            : !said.GetProperty("ok").GetBoolean() ? $"error: {said}"
            : said.GetProperty("data").GetProperty("out_of_time").GetBoolean() ? "no time" : "text";
        string[] allowed = outcome switch
        {
            "answer" => ["text", "no time"],
            "any" => ["text", "no time", "end"],
            _ => [outcome],
        };
        Assert.Contains(got, allowed);
        if (got == "end")
        {
            Assert.Equal(DeepThread.NestedTooDeep, helper.ExitCode);
            Assert.True(helper.ExitCode < 0, "pry takes a small code for one from outside, and advises to call again");
            Assert.Contains("nested in itself", helper.LastWords);
        }
        else if (got != "late")
        {
            Assert.True(helper.Call("runtimes", new { }, WaitMs) is not null, "it goes on working");
        }
    }
}
