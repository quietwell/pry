using System;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using Microsoft.Diagnostics.Runtime;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// A file of this PC must never stand in for the target's. Here the target refuses the metadata of the test
/// program, whose file does lie on this PC, at the very path that the target names.
/// </summary>
[Collection(OnPrograms.Name)]
public sealed class HostFilesTests(RunningPrograms programs)
{
    public static TheoryData<string> Variants => [.. Programs.Variants.Where(v => !v.EndsWith("-single", StringComparison.Ordinal))];

    /// <summary>What ClrMD does when nobody stops it.</summary>
    private sealed class NoLocator : IFileLocator
    {
        public string? FindPEImage(string fileName, int buildTimeStamp, int imageSize, bool checkProperties) => null;

        public string? FindPEImage(string fileName, SymbolProperties archivedUnder, ImmutableArray<byte> buildIdOrUUID,
                                   OSPlatform originalPlatform, bool checkProperties) => null;
    }

    private static ProgramMemory WithoutMetadata(RunningProgram program)
    {
        using var helper = new Helper(new ProgramMemory(program));
        helper.Rows("open", program.LiveArgs(), "runtimes");
        JsonElement module = helper.Rows("modules").Single(m =>
            m.GetProperty("name").GetString()!.StartsWith("pry-clr-fixture.", StringComparison.Ordinal));
        ulong start = Convert.ToUInt64(module.GetProperty("metadata_va").GetString(), 16);
        ulong end = start + module.GetProperty("metadata_size").GetUInt64();
        var memory = new ProgramMemory(program);
        for (ulong page = PageCache.PageOf(start); page < end; page += PageCache.PageSize)
            memory.Refused.Add(page);
        return memory;
    }

    [Variants]
    [MemberData(nameof(Variants))]
    public void Without_metadata_no_type_gets_its_name_from_this_pc(string variant)
    {
        RunningProgram program = programs[variant];
        using var helper = new Helper(WithoutMetadata(program));
        helper.Call("open", program.LiveArgs());

        // The second time ClrMD remembers that there is no file, and does not ask again.
        for (int time = 0; time < 2; time++)
        {
            JsonElement heap = helper.Call("heap_stat");
            Assert.True(heap.GetProperty("ok").GetBoolean(), heap.ToString());
            Assert.NotEqual(0, heap.GetProperty("holes").GetInt32());
            Assert.DoesNotContain("Pry.Fixture", heap.GetProperty("data").ToString());

            string address = program.Manifest.GetProperty("threads")[0].GetProperty("code_address").GetString()!;
            JsonElement method = helper.Call("method_at", new { addresses = new[] { address } });
            Assert.NotEqual(0, method.GetProperty("holes").GetInt32());
            Assert.DoesNotContain("ParkPlain", method.GetProperty("data").ToString());
            Assert.NotEqual("not_managed", method.GetProperty("data").GetProperty("rows")[0].GetProperty("status").GetString());

            JsonElement stack = helper.Call("stack");
            Assert.NotEqual(0, stack.GetProperty("holes").GetInt32());
            Assert.DoesNotContain("Pry.Fixture", stack.GetProperty("data").ToString());
        }
    }

    /// <summary>Shows that the test above tests something: without our locator the file on this PC is used.</summary>
    [Variants]
    [MemberData(nameof(Variants))]
    public void Clrmd_alone_does_take_the_name_from_this_pc(string variant)
    {
        RunningProgram program = programs[variant];
        JsonElement args = JsonSerializer.SerializeToElement(program.LiveArgs());
        RemoteReader reader = Readers.Open(WithoutMetadata(program), args.GetProperty("modules").EnumerateArray()
            .Select(m => new TargetModule(Convert.ToUInt64(m.GetProperty("base").GetString(), 16), m.GetProperty("name").GetString()!))
            .ToArray());
        using var target = new DataTarget(reader, new DataTargetOptions { FileLocator = new NoLocator() });
        using ClrRuntime runtime = target.ClrVersions.Single().CreateRuntime(Programs.Dac(variant));

        Assert.Contains(runtime.Heap.EnumerateObjects(), o => o.Type?.Name == "Pry.Fixture.Widget");
    }

    [Fact]
    public void Every_question_for_a_file_is_noted_and_never_answered_with_one_of_this_pc()
    {
        int asked = 0;
        using var folder = new PrivateFolder();
        var locator = new NoHostFiles(folder.EmptyImage, _ => asked++);
        string real = typeof(HostFilesTests).Assembly.Location;

        Assert.Equal(folder.EmptyImage, locator.FindPEImage(real, 0, 0, false));
        Assert.Equal(folder.EmptyImage, locator.FindPEImage(real.Replace('\\', '/'), SymbolProperties.Self, [], OSPlatform.Windows, false));
        // For a bare name ClrMD has no file, but would take ours for the memory of the module.
        Assert.Null(locator.FindPEImage(Path.GetFileName(real), 0, 0, true));
        Assert.Equal(3, asked);
    }

    [Fact]
    public void The_empty_image_is_valid_has_no_metadata_and_cannot_be_changed()
    {
        var folder = new PrivateFolder();
        using (FileStream file = File.OpenRead(folder.EmptyImage))
        {
            using var image = new PEReader(file);
            Assert.False(image.HasMetadata);
            Assert.Empty(image.PEHeaders.SectionHeaders);
        }
        Assert.Throws<IOException>(() => File.WriteAllBytes(folder.EmptyImage, [0]));
        Assert.Throws<IOException>(() => File.Delete(folder.EmptyImage));

        folder.Dispose();
        Assert.False(Directory.Exists(folder.Path));
    }

    [Fact]
    public void The_folder_of_a_helper_that_was_killed_is_removed()
    {
        const int Nobody = 0x7FFF_FFF1;             // process ids are multiples of 4
        string left = Directory.CreateTempSubdirectory($"pry-clrhost-{Nobody}-").FullName;
        File.WriteAllText(Path.Combine(left, "dac.dll"), "");
        using var ours = new PrivateFolder();

        using var next = new PrivateFolder();

        Assert.False(Directory.Exists(left));
        Assert.True(Directory.Exists(ours.Path));
    }

    /// <summary>Only these are open to other programs of low integrity, so a helper that is above them gets none.</summary>
    [Fact]
    public void Only_a_folder_that_is_asked_for_as_low_is_low()
    {
        using PrivateFolder low = PrivateFolder.MakeLow()!, usual = new();

        Assert.True(low.IsLow);
        Assert.False(usual.IsLow);
        Assert.Contains("(ML;OICI;NW;;;LW)", Attempts.LabelOf(low.Path));
        Assert.Contains(";NW;;;LW)", Attempts.LabelOf(low.EmptyImage));         // and so has all that is made in it
        Assert.DoesNotContain("LW)", Attempts.LabelOf(usual.Path));
        Assert.False(low.IsRemote);
        // Nothing else about it is special: the user, and whoever may be in the folder above, as in every other one.
        Assert.Equal(new DirectoryInfo(usual.Path).Parent!.FullName, new DirectoryInfo(low.Path).Parent!.FullName);
    }

    [Theory]
    [InlineData(@"C:\Windows\x\clr.dll", "clr.dll")]
    [InlineData("a/b\\c.exe", "c.exe")]
    [InlineData("C:clr.dll", "clr.dll")]
    [InlineData(@"\\?\UNC\server\share\", "")]
    [InlineData("clr.dll", "clr.dll")]
    public void Module_names_lose_their_folder(string path, string leaf) => Assert.Equal(leaf, RuntimeNames.Leaf(path));
}
