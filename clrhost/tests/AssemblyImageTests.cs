using System;
using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>A file, put together again from the two ways in which a runtime keeps it in memory.</summary>
public class AssemblyImageTests
{
    private const ulong Base = 0x1000_0000;

    /// <summary>A small assembly with code; its sections are not where the file has them once it is loaded.</summary>
    private static byte[] File { get; } = Make();

    private static byte[] Make()
    {
        var sample = new AssemblySample();
        sample.Type("N", "T", sample.Object);
        sample.Method("M", AssemblySample.Repeat([0x02], [0x17, 0x58], 8000, [0x2A]));
        return sample.Build();
    }

    private static PEHeaders HeadersOf(byte[] file) => new(new MemoryStream(file));

    /// <summary>What Windows makes of <see cref="File"/>, or of one that differs from it only in its headers.</summary>
    private static FakeMemory Mapped(byte[] file)
    {
        PEHeaders headers = HeadersOf(File);
        FakeMemory memory = new FakeMemory().Put(Base, file.AsSpan(0, headers.PEHeader!.SizeOfHeaders));
        foreach (SectionHeader section in headers.SectionHeaders)
            memory.Put(Base + (uint)section.VirtualAddress, file.AsSpan(section.PointerToRawData, section.SizeOfRawData));
        return memory;
    }

    private static AssemblyImage? Read(FakeMemory memory, bool? isFlat = null, ulong size = 0, ulong metadata = 0) =>
        AssemblyImage.FromTarget(Readers.Open(memory), Base, metadata, isFlat, size);

    private static AssemblyImage ReadFile(byte[] bytes)
    {
        string path = Path.Combine(Directory.CreateTempSubdirectory("pry-image-").FullName, "a.bin");
        System.IO.File.WriteAllBytes(path, bytes);
        try
        {
            return AssemblyImage.FromFile(path);
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(null)]              // .NET Framework does not say
    public void A_flat_image_is_the_file(bool? said)
    {
        AssemblyImage image = Read(new FakeMemory().Put(Base, File), said, said is null ? 0 : (ulong)File.Length)!;

        Assert.Equal(File, image.Bytes);
        Assert.True(image is { IsFlat: true, IsSizeKnown: true, Kind: "il", Machine: "x86", IsDll: true, Signature: null });
        Assert.Empty(image.Unreadable);
        Assert.Empty(image.NotLoaded);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(null)]
    [InlineData(true)]              // a wrong claim: only the place of the .NET header counts
    public void A_mapped_image_gets_its_sections_back_to_their_places(bool? said)
    {
        PEHeaders headers = HeadersOf(File);
        Assert.Contains(headers.SectionHeaders, s => s.VirtualAddress != s.PointerToRawData);

        AssemblyImage image = Read(Mapped(File), said, said == true ? 12345u : 0, Base + (uint)headers.CorHeader!.MetadataDirectory.RelativeVirtualAddress)!;

        Assert.Equal(File, image.Bytes);
        Assert.False(image.IsFlat);
        Assert.False(image.IsSizeKnown);
        Assert.Empty(image.Unreadable);
        Assert.Empty(image.NotLoaded);
        Assert.Equal(headers.MetadataStartOffset, image.Metadata.Offset);
        Assert.Equal(headers.MetadataSize, image.Metadata.Size);
    }

    [Fact]
    public void Refused_memory_is_named_and_nothing_else_is_lost()
    {
        SectionHeader text = HeadersOf(File).SectionHeaders[0];
        FakeMemory memory = Mapped(File);
        memory.Cut(Base + (uint)text.VirtualAddress + 0x1000, 0x234);
        int hole = text.PointerToRawData + 0x1234, end = text.PointerToRawData + 0x2000;

        TargetReader reader = Readers.Open(memory);
        AssemblyImage image = AssemblyImage.FromTarget(reader, Base, 0, false, 0)!;

        Assert.True(end <= text.PointerToRawData + text.SizeOfRawData);
        Assert.Equal([new Piece(hole, end - hole)], image.Unreadable);
        Assert.Equal(1, reader.Holes);
        Assert.Equal(File[..hole], image.Bytes[..hole]);
        Assert.Equal(new byte[end - hole], image.Bytes[hole..end]);
        Assert.Equal(File[end..], image.Bytes[end..]);
        Assert.True(image.Lacks(new Piece(hole + 5, 1)));
        Assert.False(image.Lacks(new Piece(hole - 1, 1)));
        Assert.False(image.Lacks(new Piece(end, 10)));
    }

    [Fact]
    public void What_the_file_has_and_memory_never_gets_is_named()
    {
        byte[] file = (byte[])File.Clone();
        PEHeaders headers = HeadersOf(file);
        int row = headers.PEHeaderStartOffset + headers.CoffHeader.SizeOfOptionalHeader;
        SectionHeader text = headers.SectionHeaders[0];
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(row + 8), 0x1001);     // its virtual size: two pages
        int security = headers.PEHeaderStartOffset + 96 + 4 * 8;
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(security), file.Length);
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(security + 4), 9000);
        Assert.True(text.SizeOfRawData > 0x2000);

        FakeMemory memory = Mapped(file);
        for (int behind = 0x2000; behind < text.SizeOfRawData; behind += PageCache.PageSize)
            memory.Cut(Base + (uint)(text.VirtualAddress + behind), 0);

        AssemblyImage image = Read(memory, false)!;

        Assert.Equal([new Piece(text.PointerToRawData + 0x2000, text.SizeOfRawData - 0x2000)], image.NotLoaded);
        Assert.Empty(image.Unreadable);
        Assert.Equal(new Piece(file.Length, 9000), image.Signature);
        Assert.Equal(file.Length, image.Bytes.Length);
    }

    [Fact]
    public void A_flat_image_of_unknown_length_does_not_hide_that_something_follows()
    {
        byte[] signed = [.. File, .. new byte[40]];
        PEHeaders headers = HeadersOf(File);
        BinaryPrimitives.WriteInt32LittleEndian(signed.AsSpan(headers.PEHeaderStartOffset + 96 + 4 * 8), File.Length);
        BinaryPrimitives.WriteInt32LittleEndian(signed.AsSpan(headers.PEHeaderStartOffset + 96 + 4 * 8 + 4), 40);

        Assert.True(Read(new FakeMemory().Put(Base, signed)) is { IsSizeKnown: true } image && image.Bytes.SequenceEqual(signed));
        Assert.False(Read(new FakeMemory().Put(Base, [.. File, 1]))!.IsSizeKnown);
        Assert.False(Read(new FakeMemory().Put(Base, [.. File, .. new byte[0x2000]]))!.IsSizeKnown);
    }

    [Fact]
    public void After_a_stop_there_is_no_image()
    {
        FakeMemory whole = Mapped(File);
        Read(whole, false);
        for (int reads = 0; reads < whole.Reads.Count; reads++)
        {
            FakeMemory memory = Mapped(File);
            memory.StopAt = reads;
            TargetReader reader = Readers.Open(memory);
            Assert.Null(AssemblyImage.FromTarget(reader, Base, 0, false, 0));
            Assert.Equal(StopReason.ReadBudget, reader.Stop);
        }
    }

    [Fact]
    public void Headers_that_are_refused_are_not_called_damaged()
    {
        FakeMemory memory = Mapped(File);
        memory.Cut(Base, 0x20);
        Assert.Equal("read_failed", Assert.Throws<OpException>(() => Read(memory)).Kind);

        memory = Mapped(File);
        memory.Cut(PageCache.PageOf(Base + (uint)HeadersOf(File).PEHeader!.CorHeaderTableDirectory.RelativeVirtualAddress), 0);
        Assert.Equal("read_failed", Assert.Throws<OpException>(() => Read(memory)).Kind);
        Assert.Equal("read_failed", Assert.Throws<OpException>(() => Read(memory, false)).Kind);

        Assert.Equal("pe_parse", Assert.Throws<OpException>(() => Read(new FakeMemory().Put(Base, new byte[0x3000]))).Kind);
    }

    /// <summary>Every number in the headers can be a lie. None may cost much time or memory, or lead to anything but a refusal.</summary>
    [Fact]
    public void Changed_headers_do_no_harm()
    {
        var random = new Random(20261225);
        int start = HeadersOf(File).PEHeaderStartOffset - 24;
        uint[] values = [0, 1, 0x200, 0x1000, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF, 0xFFFF, 0x0FFF_FFFF, 0x0800_0000, 0x3FFF_FFFF];
        var watch = Stopwatch.StartNew();
        int refused = 0;
        const int Trials = 3000;
        for (int trial = 0; trial < Trials; trial++)
        {
            byte[] file = (byte[])File.Clone();
            for (int i = random.Next(1, 5); i > 0; i--)
                BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(start + random.Next(0, 0x1C0 / 2) * 2), values[random.Next(values.Length)]);
            FakeMemory memory = Mapped(File).Put(Base, file.AsSpan(0, 0x200));
            memory.StopAt = 300;                // pry has a budget, too
            foreach (Func<AssemblyImage?> read in (Func<AssemblyImage?>[])[
                () => Read(memory), () => Read(new FakeMemory().Put(Base, file), true, (ulong)file.Length), () => ReadFile(file)])
            {
                try
                {
                    if (read() is AssemblyImage image)
                    {
                        Assert.InRange(image.Bytes.Length, 0, AssemblyImage.MaxSize);
                        Assert.Contains(image.Kind, (string[])["il", "mixed", "readytorun", "ngen", "none"]);
                        _ = image.Metadata;
                    }
                }
                catch (OpException e)
                {
                    refused++;
                    Assert.Contains(e.Kind, (string[])["pe_parse", "read_failed", "input_too_large"]);
                }
            }
        }
        Assert.InRange(refused, 100, Trials * 3 - 100);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(90), $"{watch.Elapsed}");
    }

    [Theory]
    [InlineData("Plugin", "Plugin")]
    [InlineData(@"..\..\Windows\System32\evil", "_.._Windows_System32_evil")]
    [InlineData("a b\n\"c\"; rm $(x)", "a_b__c___rm___x_")]
    [InlineData("...", null)]
    [InlineData("\u202Eexe.gnp", "_exe.gnp")]
    public void The_name_of_an_assembly_is_harmless(string name, string? clean) => Assert.Equal(clean, DumpAssembly.Clean(name));
}
