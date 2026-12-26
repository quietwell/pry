using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Pry.ClrHost.Ops;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>What an assembly calls itself, from a few pages of its metadata.</summary>
public class AssemblyNamesTests
{
    private const ulong Base = 0x1000_0000;

    private static byte[] MetadataOf(byte[] file)
    {
        using var reader = new PEReader(new MemoryStream(file));
        return reader.GetMetadata().GetContent().ToArray();
    }

    /// <summary>An assembly of this name with as many types as make its metadata long.</summary>
    private static byte[] Make(string name, int types = 0)
    {
        var sample = new AssemblySample(name);
        for (int i = 0; i < types; i++)
            sample.Type("N", $"Type{i}", sample.Object);
        return MetadataOf(sample.Build());
    }

    private static (bool IsTold, string? Name, TargetReader Reader) Read(FakeMemory memory, int size, ulong at = Base)
    {
        TargetReader reader = Readers.Open(memory);
        OwnName own = Assert.Single(AssemblyNames.Read(reader, [(at, (ulong)size)]));
        return (own.IsTold, own.Name, reader);
    }

    /// <summary>The second judge is reflection, on every assembly that these tests were built with.</summary>
    [Fact]
    public void Every_assembly_has_the_name_that_reflection_gives_it()
    {
        var memory = new FakeMemory();
        var places = new List<(ulong Address, ulong Size)>();
        var expected = new List<OwnName>();
        ulong at = Base + 0x208;
        foreach (string path in Directory.GetFiles(AppContext.BaseDirectory, "*.dll"))
        {
            try
            {
                expected.Add(new OwnName(true, AssemblyName.GetAssemblyName(path).Name));
            }
            catch (BadImageFormatException)
            {
                continue;                           // not one of .NET
            }
            byte[] metadata = MetadataOf(File.ReadAllBytes(path));
            memory.Put(at, metadata);
            places.Add((at, (ulong)metadata.Length));
            at += (uint)metadata.Length + 0x10;
        }
        expected.Add(new OwnName(true, null));
        places.Add(default);
        Assert.True(places.Count > 100);
        TargetReader reader = Readers.Open(memory);

        OwnName[] names = AssemblyNames.Read(reader, [.. places]);

        Assert.Equal(expected, names);
        Assert.False(reader.Incomplete);
        // a few pages of each, and not a request for each
        Assert.InRange(memory.Reads.Sum(r => r.Sum(c => c.Size)) / places.Count, 0, 5 * PageCache.PageSize);
        Assert.InRange(memory.Reads.Count, 4, 4 * (places.Count / AssemblyNames.AtOnce + 2));
    }

    [Theory]
    [InlineData("Names")]
    [InlineData("a b\n\"c\u202E \u20AC")]
    [InlineData("x")]
    public void Any_name_is_read_as_it_is(string name)
    {
        byte[] metadata = Make(name, types: 2000);
        Assert.Equal((true, name), Read(new FakeMemory().Put(Base, metadata), metadata.Length) is var found ? (found.IsTold, found.Name) : default);
    }

    [Fact]
    public void A_long_name_is_cut_and_a_missing_one_is_none()
    {
        byte[] metadata = Make(new string('n', 9000));
        (bool isTold, string? name, _) = Read(new FakeMemory().Put(Base, metadata), metadata.Length);
        Assert.Equal((true, new string('n', Text.MaxLength + 1)), (isTold, name));

        metadata = Make("");
        (isTold, name, _) = Read(new FakeMemory().Put(Base, metadata), metadata.Length);
        Assert.Equal((true, null), (isTold, name));
    }

    /// <summary>Each page that is needed is missed when it is refused, and no other one is.</summary>
    [Fact]
    public void What_the_target_refuses_is_missing()
    {
        byte[] metadata = Make("Names", types: 5000);
        int needed = 0;
        for (ulong page = Base; page < Base + (uint)metadata.Length; page += PageCache.PageSize)
        {
            var memory = new FakeMemory().Put(Base, metadata);
            memory.Cut(page, 0);

            (bool isTold, string? name, TargetReader reader) = Read(memory, metadata.Length);

            needed += isTold ? 0 : 1;
            Assert.Equal((isTold ? "Names" : null, !isTold), (name, reader.Incomplete));
        }
        Assert.InRange(needed, 2, 4);
        Assert.True(metadata.Length > 20 * PageCache.PageSize);
    }

    /// <summary>Every byte of the header can be a lie.</summary>
    [Fact]
    public void Damaged_metadata_gives_a_name_or_none()
    {
        byte[] metadata = Make("Names", types: 50);
        var random = new Random(20);
        int refused = 0;
        for (int trial = 0; trial < 3000; trial++)
        {
            byte[] damaged = (byte[])metadata.Clone();
            for (int i = random.Next(1, 6); i > 0; i--)
                damaged[random.Next(0, 0x180)] = (byte)random.Next(256);
            (bool isTold, string? name, TargetReader reader) = Read(new FakeMemory().Put(Base, damaged), damaged.Length);
            Assert.Equal(isTold, !reader.Incomplete);
            refused += isTold ? 0 : 1;
        }
        Assert.InRange(refused, 300, 2900);
        foreach (ulong size in (ulong[])[0, 1, 31, 33, 0x7FFF_FFFF, ulong.MaxValue])
        {
            TargetReader reader = Readers.Open(new FakeMemory().Put(Base, metadata));
            Assert.Equal(default, Assert.Single(AssemblyNames.Read(reader, [(Base, size)])));
            Assert.True(reader.Incomplete);
        }
    }
}
