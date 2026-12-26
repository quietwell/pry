using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.RegularExpressions;
using System.Threading;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>From the name that somebody gives to the type that is meant.</summary>
public sealed class AssemblyTypesTests : IDisposable
{
    private readonly PEReader _file = new(File.OpenRead(typeof(AssemblyTypesTests).Assembly.Location));
    private readonly AssemblyTypes _types;

    public AssemblyTypesTests() => _types = new AssemblyTypes(_file.GetMetadataReader(), CancellationToken.None);

    public void Dispose() => _file.Dispose();

    public class Outer<T>
    {
        public int Number;

        public event Action? Rang;

        public string Text => $"{Number}{typeof(T)}{Rang}";

        public class Inner<TKey, TValue>
        {
            public (TKey?, TValue?) Pair;
        }

        public class Plain;
    }

    public class Twin;

    public class Twin<T>
    {
        public T? Item;
    }

    [Theory]
    [InlineData("System.Collections.Generic.List<System.Int32>", "System.Collections.Generic.List`1")]
    [InlineData("A.B<C<D, E>, F[]>+G<H>", "A.B`2+G`1")]
    [InlineData("A.B/C", "A.B+C")]
    [InlineData("A.B[]", "A.B")]
    [InlineData("A.B<C[,]>[,][]", "A.B`1")]
    [InlineData("A.<Run>d__5", "A.<Run>d__5")]
    [InlineData("A+<>c__DisplayClass1_0<T>", "A+<>c__DisplayClass1_0`1")]
    [InlineData("<Module>", "<Module>")]
    [InlineData("A<", "A<")]
    [InlineData("[]", "[]")]
    public void Names_are_brought_into_one_form(string name, string plain) => Assert.Equal(plain, AssemblyTypes.Plain(name));

    [Theory]
    [InlineData("AssemblyTypesTests+Outer`1")]
    [InlineData("AssemblyTypesTests+Outer`1+Inner`2")]
    [InlineData("AssemblyTypesTests/Outer`1/Inner`2")]
    [InlineData("AssemblyTypesTests.Outer.Inner")]
    [InlineData("AssemblyTypesTests.Outer<T>.Inner<TKey, TValue>")]
    [InlineData("AssemblyTypesTests+Outer<System.String>+Inner<System.Int32, System.Object>[]")]
    [InlineData("assemblytypestests+outer+INNER")]
    [InlineData("AssemblyTypesTests+Twin")]             // the other one has a type parameter, and this name is exact
    [InlineData("AssemblyTypesTests+Twin<T>")]
    public void Nested_and_generic_types_are_found(string name)
    {
        TypeDefinitionHandle found = _types.Find("Pry.ClrHost.Tests." + name);
        Type type = typeof(AssemblyTypesTests).Module.ResolveType(MetadataTokens.GetToken(found));
        Assert.Equal(type.FullName, _types.NameOf(found));
        bool isInner = name.Contains("inner", StringComparison.OrdinalIgnoreCase), isTwin = name.Contains("Twin");
        Assert.Equal(isInner ? typeof(Outer<>.Inner<,>) : !isTwin ? typeof(Outer<>) : name.Contains('<') ? typeof(Twin<>) : typeof(Twin), type);
    }

    [Fact]
    public void Every_type_has_the_name_that_reflection_gives_it()
    {
        Type[] all = typeof(AssemblyTypesTests).Assembly.GetTypes();
        Assert.True(all.Length > 50);
        Assert.All(all, t => Assert.Equal(t.MetadataToken, MetadataTokens.GetToken(_types.Find(t.FullName!))));
    }

    [Theory]
    [InlineData("Pry.ClrHost.Tests.AssemblyTypeTests", "Pry.ClrHost.Tests.AssemblyTypesTests")]
    [InlineData("Wrong.Space.AssemblyTypesTests", "Pry.ClrHost.Tests.AssemblyTypesTests")]
    [InlineData("AssemblyTypesTests", "Pry.ClrHost.Tests.AssemblyTypesTests")]
    [InlineData("Pry.ClrHost.Tests.AssemblyTypesTests+Outr", "\"Pry.ClrHost.Tests.AssemblyTypesTests+Outer_1\"")]
    [InlineData("Pry.ClrHost.Tests.AssemblyTypesTests.Outer.Number", "token='0x04")]
    [InlineData("Pry.ClrHost.Tests.AssemblyTypesTests.Outer.Text", "(property)")]
    [InlineData("zzzzzzzzzzzzzzzz", "category='types'")]
    public void A_type_that_is_not_there_leads_to_similar_names(string name, string hint)
    {
        var error = Assert.Throws<OpException>(() => _types.Find(name));
        Assert.Equal("type_not_found", error.Kind);
        Assert.Contains(hint, error.Hint);
        Assert.True(error.Hint.Length < 2000);
        // a quoted name is changed where it has quotation marks, so its token goes with it
        foreach (Match one in Regex.Matches(error.Hint, "(0x02[0-9a-f]{6}) \"([^\"]*)\""))
        {
            string found = _types.NameOf(_types.OwnerOf(_types.Resolve(Convert.ToInt32(one.Groups[1].Value, 16))))!;
            Assert.Equal(found.Replace('`', '_'), one.Groups[2].Value);
        }
    }

    [Fact]
    public void Two_types_that_fit_are_both_named()
    {
        var error = Assert.Throws<OpException>(() => _types.Find("Pry.ClrHost.Tests.AssemblyTypesTests+TWIN"));
        Assert.Equal("bad_arg", error.Kind);
        Assert.Contains($"0x{typeof(Twin).MetadataToken:x8}", error.Hint);
        Assert.Contains($"0x{typeof(Twin<>).MetadataToken:x8}", error.Hint);
    }

    [Fact]
    public void Tokens_lead_to_members_and_their_types()
    {
        Type outer = typeof(Outer<>);
        foreach (MemberInfo member in (MemberInfo[])[outer, outer.GetField("Number")!, outer.GetProperty("Text")!, outer.GetEvent("Rang")!,
                                                     outer.GetMethod("get_Text")!])
        {
            EntityHandle handle = _types.Resolve(member.MetadataToken);
            Assert.Equal(outer.MetadataToken, MetadataTokens.GetToken(_types.OwnerOf(handle)));
            Assert.Equal(member is Type ? outer.FullName : member.Name, _types.MemberName(handle));
            Assert.Equal(member.MemberType switch { MemberTypes.NestedType => "type", var kind => kind.ToString().ToLowerInvariant() },
                         AssemblyTypes.KindOf(handle));
        }
        Assert.Equal("member_not_found", Assert.Throws<OpException>(() => _types.Resolve(0x06FF_FFFF)).Kind);
        Assert.Equal("member_not_found", Assert.Throws<OpException>(() => _types.Resolve(0x0200_0000)).Kind);
        Assert.Equal("bad_arg", Assert.Throws<OpException>(() => _types.Resolve(0x0A00_0001)).Kind);
        Assert.Equal("bad_arg", Assert.Throws<OpException>(() => _types.Resolve(0x7000_0001)).Kind);
    }

    [Fact]
    public void Types_that_are_nested_in_a_circle_have_no_name_and_do_not_stop_the_others()
    {
        var sample = new AssemblySample();
        TypeDefinitionHandle a = sample.Type("N", "A", sample.Object, TypeAttributes.NestedPublic);
        TypeDefinitionHandle b = sample.Type("N", "B", sample.Object, TypeAttributes.NestedPublic);
        TypeDefinitionHandle whole = sample.Type("N", "C", sample.Object);
        sample.Metadata.AddNestedType(a, b);
        sample.Metadata.AddNestedType(b, a);
        using var file = new PEReader(new MemoryStream(sample.Build()));

        var types = new AssemblyTypes(file.GetMetadataReader(), CancellationToken.None);

        Assert.Null(types.NameOf(a));
        Assert.Null(types.NameOf(b));
        Assert.Equal(whole, types.Find("N.C"));
        Assert.Contains("nested in itself", types.WhyNoName(a));
        Assert.Equal("type_not_found", Assert.Throws<OpException>(() => types.Find("N.A")).Kind);
    }

    /// <summary>.NET runs types with names of any length; tools that hide programs make such names.</summary>
    [Fact]
    public void A_long_name_is_a_name()
    {
        string letters = new('\u20AC', 1100), other = letters[..^1] + "x", part = new('p', 100);
        var sample = new AssemblySample();
        TypeDefinitionHandle one = sample.Type("N", letters, sample.Object), two = sample.Type("N", other + "`1", sample.Object);
        TypeDefinitionHandle inner = sample.Type("Deep", part, sample.Object);
        for (int i = 1; i < 15; i++)
        {
            TypeDefinitionHandle next = sample.Type("", part, sample.Object, TypeAttributes.NestedPublic);
            sample.Metadata.AddNestedType(next, inner);
            inner = next;
        }
        using var file = new PEReader(new MemoryStream(sample.Build()));

        var types = new AssemblyTypes(file.GetMetadataReader(), CancellationToken.None);

        Assert.Equal(one, types.Find("N." + letters));
        Assert.Equal(two, types.Find($"N.{other}<System.Int32>"));
        Assert.Equal(two, types.Find("n." + other.ToUpperInvariant()));
        Assert.Equal(inner, types.Find("Deep." + string.Join('/', Enumerable.Repeat(part, 15))));
        Assert.Equal("type_not_found", Assert.Throws<OpException>(() => types.Find("N." + letters + "y")).Kind);
        foreach (TypeDefinitionHandle type in (TypeDefinitionHandle[])[one, two, inner])
        {
            string shown = types.NameOf(type)!;
            Assert.StartsWith(type == inner ? "Deep." + part : "N.\u20AC", shown);
            Assert.True((bool)new Row().Text("name", shown)["truncated"]!);
        }
    }

    [Fact]
    public void A_type_with_a_long_name_can_be_decompiled()
    {
        string name = new('L', 1103);
        var sample = new AssemblySample();
        int token = MetadataTokens.GetToken(sample.Type("N", name, sample.Object));
        sample.Method("Short", [0x02, 0x2A]);
        sample.Method(new string('m', 3000), [0x02, 0x2A]);
        string path = Path.Combine(Directory.CreateTempSubdirectory("pry-long-").FullName, "a.bin");
        File.WriteAllBytes(path, sample.Build());
        using var helper = new Helper();

        foreach (object args in (object[])[new { file = path, token }, new { file = path, type = "N." + name }])
        {
            System.Text.Json.JsonElement answer = helper.Call("decompile", args);
            Assert.True(Helper.IsComplete(answer), answer.ToString());
            Assert.Contains("class " + name, answer.GetProperty("data").GetProperty("text").GetString());
            Assert.StartsWith("N.LLL", answer.GetProperty("data").GetProperty("row").GetProperty("name").GetString());
            Assert.Equal(["Short", new string('m', 1024)],
                answer.GetProperty("data").GetProperty("members").EnumerateArray().Select(m => m.GetProperty("name").GetString()!));
        }
        Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
    }

    [Theory]
    [InlineData("", "", 0)]
    [InlineData("Widget", "widget", 0)]
    [InlineData("Widget", "Wigdet", 2)]
    [InlineData("Widget", "Gadget", 2)]
    [InlineData("abc", "abcdefgh", 4)]          // given up: more than the limit of 3
    public void Letters_that_differ_are_counted(string a, string b, int distance) => Assert.Equal(distance, Near.Distance(a, b, 3));
}
