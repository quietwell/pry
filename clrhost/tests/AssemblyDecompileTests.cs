using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Text.Json;
using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.Metadata;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>Files as C#, without any target.</summary>
public sealed class AssemblyDecompileTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("pry-decompile-").FullName;
    private readonly Helper _helper = new();

    public void Dispose()
    {
        _helper.Dispose();
        Directory.Delete(_folder, recursive: true);
    }

    private string Write(string name, byte[] bytes)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private JsonElement Ok(object args)
    {
        JsonElement answer = _helper.Call("decompile", args);
        Assert.True(Helper.IsComplete(answer), answer.ToString());
        return answer.GetProperty("data");
    }

    private string Refused(string kind, object args)
    {
        JsonElement answer = _helper.Call("decompile", args);
        Assert.False(answer.GetProperty("ok").GetBoolean(), answer.ToString());
        Assert.Equal(kind, answer.GetProperty("kind").GetString());
        return $"{answer.GetProperty("error").GetString()} {answer.GetProperty("hint").GetString()}";
    }

    /// <summary>class T : Planted.Base { static int Add(int x) => x + 1; static int Bad(int x) => (damaged) }</summary>
    private static byte[] Sample(out int add, out int bad)
    {
        var sample = new AssemblySample();
        AssemblyReferenceHandle planted = sample.Metadata.AddAssemblyReference(sample.Metadata.GetOrAddString("Planted"),
            new Version(1, 2, 3, 4), default, default, 0, default);
        TypeReferenceHandle parent = sample.Metadata.AddTypeReference(planted, sample.Metadata.GetOrAddString("Planted"),
            sample.Metadata.GetOrAddString("Base"));
        sample.Type("N", "T", parent);
        add = MetadataTokens.GetToken(sample.Method("Add", [0x02, 0x17, 0x58, 0x2A]));
        MethodDefinitionHandle damaged = sample.Method("Bad", AssemblySample.Repeat([], [0x00], 100, [0x2A]));
        bad = MetadataTokens.GetToken(damaged);
        return sample.Build();
    }

    [Fact]
    public void A_file_needs_no_target()
    {
        string path = Write("a.bin", Sample(out int add, out int bad));

        JsonElement data = Ok(new { file = path, type = "N.T" });
        string text = data.GetProperty("text").GetString()!;
        Assert.Contains("namespace N;", text);
        Assert.Contains("public class T : Base", text);
        Assert.Contains("return P_0 + 1;", text);
        Assert.Equal([add, bad], data.GetProperty("members").EnumerateArray()
            .Select(m => Convert.ToInt32(m.GetProperty("token").GetString(), 16)));
        Assert.Equal(4, data.GetProperty("members")[0].GetProperty("il_size").GetInt32());
        Assert.Equal(0, data.GetProperty("row").GetProperty("problem_count").GetInt32());

        Assert.StartsWith("public static int Add(int P_0)", Ok(new { file = path, token = add }).GetProperty("text").GetString());
    }

    [Fact]
    public void A_text_comes_in_parts()
    {
        string path = Write("a.bin", Sample(out int add, out _));
        JsonElement all = Ok(new { file = path, type = "N.T" });
        string whole = all.GetProperty("text").GetString()!;
        Assert.NotEqual(all.GetProperty("text_id").GetString(), Ok(new { file = path, token = add }).GetProperty("text_id").GetString());

        string joined = "";
        for (int line = 0; joined.Length < whole.Length;)
        {
            JsonElement part = Ok(new { file = path, type = "N.T", first_line = line, max_lines = 3 });
            Assert.Equal(line, part.GetProperty("first_line").GetInt32());
            Assert.Equal(all.GetProperty("text_id").GetString(), part.GetProperty("text_id").GetString());
            joined += part.GetProperty("text").GetString();
            line += part.GetProperty("lines").GetInt32();
        }
        Assert.Equal(whole, joined);
        Assert.Equal("", Ok(new { file = path, type = "N.T", first_line = 5000 }).GetProperty("text").GetString());
    }

    [Theory]
    [InlineData("a\nbb\nccc\n", 0, 9, 100, "a\nbb\nccc\n", 3, 3, null)]
    [InlineData("a\nbb\nccc", 1, 1, 100, "bb\n", 1, 3, null)]
    [InlineData("a\nbb\nccc", 0, 9, 5, "a\nbb\n", 2, 3, null)]
    [InlineData("a\nbb\nccc", 2, 9, 2, "cc", 1, 3, 3)]
    [InlineData("a\nbbbb\nccc", 1, 9, 2, "bb", 1, 3, 4)]
    [InlineData("a\nbb\nccc", 3, 9, 9, "", 0, 3, null)]
    [InlineData("", 0, 9, 9, "", 0, 0, null)]
    [InlineData("x\U0001F600y", 0, 9, 2, "x", 1, 1, 4)]          // no half of a character
    public void Excerpts(string text, int first, int lines, int chars, string part, int count, int all, int? lineChars)
    {
        Excerpt found = Excerpt.Of(text, first, lines, chars);

        Assert.Equal((part, first, count, all, lineChars),
            (text.Substring(found.Start, found.Length), found.FirstLine, found.Lines, found.AllLines, found.LineChars));
    }

    [Fact]
    public void A_piece_is_never_larger_than_it_may_be()
    {
        var random = new Random(7);
        char[] all = ['a', '"', '\\', '\n', '\t', '\0', '<', '\u00E9', '\u20AC', '\uE000', '\uD83D', '\uDE00', '~', '\u007F'];
        for (int trial = 0; trial < 500; trial++)
        {
            string text = string.Concat(random.GetItems(all, 200)), rest = text, joined = "";
            int most = random.Next(12, 300);
            while (rest.Length != 0)
            {
                int count = Characters.Fitting(rest, most);
                Assert.InRange(count, 1, rest.Length);
                Assert.True(Json.Write(rest[..count]).Length - 2 <= most);
                Assert.False(count < rest.Length && char.IsSurrogatePair(rest[count - 1], rest[count]));
                (joined, rest) = (joined + rest[..count], rest[count..]);
            }
            Assert.Equal(text, joined);
        }
    }

    /// <summary>static string Big() => (as many characters that the text shows as "\u0001")</summary>
    private static byte[] Long(int count)
    {
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        int text = MetadataTokens.GetToken(sample.Metadata.GetOrAddUserString(new string('\u0001', count)));
        sample.Method("Big", [0x72, .. BitConverter.GetBytes(text), 0x2A],
            signature: sample.Metadata.GetOrAddBlob(new byte[] { 0, 0, 0x0E }));
        return sample.Build();
    }

    [Fact]
    public void A_text_that_is_too_long_for_one_answer_comes_in_pieces()
    {
        const int Count = 3_000_000;
        string path = Write("a.bin", Long(Count));
        JsonElement data = Ok(new { file = path, type = "N.T" });

        string text = data.GetProperty("text").GetString()!, id = data.GetProperty("text_id").GetString()!;
        int end = data.GetProperty("end_char").GetInt32();
        Assert.Equal((0, text.Length), (data.GetProperty("from_char").GetInt32(), data.GetProperty("to_char").GetInt32()));
        Assert.Equal(data.GetProperty("all_chars").GetInt32(), end);
        Assert.True(text.Length < end, "else this tests nothing");
        for (int pieces = 1; text.Length < end; pieces++)
        {
            Assert.True(pieces < 10);
            JsonElement more = Ok(new { more_of = id, from_char = text.Length, end_char = end });
            text += more.GetProperty("text").GetString();
            Assert.Equal(text.Length, more.GetProperty("to_char").GetInt32());
        }
        Assert.Contains($"return \"{string.Concat(Enumerable.Repeat("\\u0001", Count))}\";", text);
        Assert.EndsWith("\n}\n", text);

        // one line, and only as much of it as was asked for
        int line = text.AsSpan(0, text.IndexOf("return", StringComparison.Ordinal)).Count('\n');
        data = Ok(new { file = path, type = "N.T", first_line = line, max_chars = 5000 });
        Assert.Equal(5000, data.GetProperty("text").GetString()!.Length);
        Assert.Equal(6 * Count + "\t\treturn \"\";".Length, data.GetProperty("line_chars").GetInt32());

        // the wrong text, or a place that is not in it
        foreach (object args in (object[])[new { more_of = "0", from_char = 0, end_char = 9 }, new { more_of = id, from_char = 9, end_char = 3 },
                                           new { more_of = id, from_char = 0, end_char = int.MaxValue }, new { more_of = id, from_char = -1, end_char = 9 }])
        {
            Assert.False(Ok(args).TryGetProperty("text", out _));
        }
    }

    [Fact]
    public void A_text_without_end_is_full_and_says_so()
    {
        using var text = new AssemblyText(10);
        text.Write("123456");
        Assert.False(text.IsFull);
        Assert.Throws<AssemblyText.FullException>(() => text.Write("789\U0001F600"));       // half of it would fit
        Assert.Equal("123456789", text.ToString());
        Assert.True(text.IsFull);
    }

    [Fact]
    public void Lines_end_with_a_line_feed_only()
    {
        using var text = new AssemblyText();
        text.WriteLine("a");
        text.Write("b\r\nc\r");
        text.Write('\r');
        text.Write("\r\nd".ToCharArray());
        text.Write(null as string);
        Assert.Equal("a\nb\nc\nd", text.ToString());
    }

    [Fact]
    public void Damaged_code_is_named()
    {
        byte[] file = Sample(out int add, out int bad);
        using var reader = new System.Reflection.PortableExecutable.PEReader(new MemoryStream(file));
        int address = reader.GetMetadataReader().GetMethodDefinition((MethodDefinitionHandle)MetadataTokens.EntityHandle(bad)).RelativeVirtualAddress;
        int section = reader.PEHeaders.GetContainingSectionIndex(address);
        int offset = address - reader.PEHeaders.SectionHeaders[section].VirtualAddress + reader.PEHeaders.SectionHeaders[section].PointerToRawData;
        BitConverter.GetBytes(0x7FFFFFFF).CopyTo(file, offset + 4 * (file[offset] & 3) / 3);     // the length, if the header has one
        file[offset] = 0xFF;

        JsonElement row = Ok(new { file = Write("a.bin", file), type = "N.T" }).GetProperty("row");

        JsonElement problem = Assert.Single(row.GetProperty("problems").EnumerateArray());
        Assert.Equal((bad, "Bad"), (Convert.ToInt32(problem.GetProperty("token").GetString(), 16), problem.GetProperty("name").GetString()));
        Assert.Contains("damaged", problem.GetProperty("problem").GetString());
        Assert.NotEqual(add, bad);
    }

    [Fact]
    public void Refusals_say_why()
    {
        string path = Write("a.bin", Sample(out _, out _));

        Refused("bad_arg", new { file = path });
        Refused("bad_arg", new { file = path, type = "N.T", token = 1 });
        Assert.Contains("N.T", Refused("type_not_found", new { file = path, type = "N.t2" }));
        Refused("member_not_found", new { file = path, token = 0x0600FFFF });
        Refused("file_not_found", new { file = Path.Combine(_folder, "none.bin"), type = "N.T" });
        Refused("pe_parse", new { file = Write("b.bin", new byte[4096]), type = "N.T" });
        Assert.Contains("no .NET", Refused("pe_parse", new { file = Path.Combine(Environment.SystemDirectory, "version.dll"), type = "N.T" }));
    }

    [Fact]
    public void No_file_of_this_PC_is_a_reference()
    {
        // where the decompiler's own resolver looks first: beside the file
        var other = new AssemblySample("Planted");
        other.Type("Planted", "Base", other.Object);
        Write("Planted.dll", other.Build());
        string path = Write("a.dll", Sample(out _, out _));
        using var file = new PEFile(path);
        var own = new UniversalAssemblyResolver(path, throwOnError: false, targetFramework: null);
        foreach (ICSharpCode.Decompiler.Metadata.AssemblyReference reference in file.AssemblyReferences)
        {
            using var found = own.Resolve(reference) as PEFile;
            Assert.NotNull(found);
            Assert.StartsWith(reference.Name == "Planted" ? _folder : Environment.GetFolderPath(Environment.SpecialFolder.Windows), found.FileName,
                              StringComparison.OrdinalIgnoreCase);
        }

        JsonElement row = Ok(new { file = path, type = "N.T" }).GetProperty("row");

        Assert.Empty(row.GetProperty("references_used").EnumerateArray());
        Assert.Equal(["Planted, 1.2.3.4", "mscorlib, 4.0.0.0"],
            row.GetProperty("references_missing").EnumerateArray().Select(r => r.GetString()!).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void No_documentation_of_this_PC_gets_into_the_text()
    {
        const string Words = """
            <?xml version="1.0"?>
            <doc>
              <assembly><name>assembly</name></assembly>
              <members>
                <member name="T:N.T">
                  <summary>planted words</summary>
                </member>
              </members>
            </doc>
            """;
        string path = Write("assembly.dll", Sample(out _, out _));
        File.WriteAllText(Path.Combine(_folder, "assembly.xml"), Words);
        using (var file = new PEFile(path))
        {
            var decompiler = new CSharpDecompiler(file, AssemblyReferences.None(), new DecompilerSettings());
            Assert.Contains("planted words", decompiler.DecompileWholeModuleAsString());
        }

        Assert.DoesNotContain("planted", Ok(new { file = path, type = "N.T" }).GetProperty("text").GetString());
    }
}
