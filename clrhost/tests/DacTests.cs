using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// Which debugging DLLs are accepted. The genuine one is that of the runtime this very test runs on: it is
/// self-contained, so the DLL lies next to it.
/// </summary>
public sealed class DacTests : IDisposable
{
    private static readonly string s_genuine = Path.Combine(AppContext.BaseDirectory, "mscordaccore.dll");
    private static readonly Version s_version = VersionOf(s_genuine);

    private readonly string _folder = Directory.CreateTempSubdirectory("pry-clrhost-tests-").FullName;

    private string Cache => Path.Combine(_folder, "cache");

    public DacTests() => Directory.CreateDirectory(Path.Combine(_folder, "private"));

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static Version VersionOf(string path)
    {
        FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
        return new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
    }

    private Dac Look(string path = "", params string[] servers) => new(
        new DacSources(path, servers.Length != 0, servers, Cache), Path.Combine(_folder, "private"), CancellationToken.None);

    private static WantedDac Wanted(Version? version = null, params DacKey[] keys) =>
        new("mscordaccore.dll", version ?? s_version, keys);

    private string Put(string name, byte[] bytes)
    {
        string path = Path.Combine(_folder, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static void AssertUntrusted(Dac search, WantedDac wanted)
    {
        Assert.Null(search.Find(wanted));
        Assert.True(search.FoundUntrusted, search.Reason);
        Assert.Contains("not signed by Microsoft", search.Reason);
    }

    [Fact]
    public void The_genuine_one_is_accepted_as_a_copy_that_cannot_be_changed()
    {
        using DacFile file = Look(s_genuine).Find(Wanted())!;

        Assert.Equal(("config", "mscordaccore.dll"), (file.Origin, file.Name));
        Assert.StartsWith(Path.Combine(_folder, "private"), file.Path);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(s_genuine))), file.Sha256);
        Assert.Throws<IOException>(() => File.WriteAllBytes(file.Path, [0]));
        Assert.Throws<IOException>(() => File.Delete(file.Path));
    }

    [Theory]
    [InlineData(0.1)]
    [InlineData(0.5)]
    [InlineData(0.9)]
    public void One_changed_byte_is_refused(double where)
    {
        byte[] bytes = File.ReadAllBytes(s_genuine);
        bytes[(int)(bytes.Length * where)] ^= 1;

        AssertUntrusted(Look(Put("mscordaccore.dll", bytes)), Wanted());
    }

    [Fact]
    public void An_unsigned_dll_is_refused() =>
        AssertUntrusted(Look(Put("mscordaccore.dll", File.ReadAllBytes(typeof(DacTests).Assembly.Location))), Wanted());

    [Fact]
    public void Notepad_is_refused() =>
        AssertUntrusted(Look(Path.Combine(Environment.SystemDirectory, "notepad.exe")), Wanted());

    [Fact]
    public void A_dll_that_microsoft_signed_for_something_else_is_refused() =>
        AssertUntrusted(Look(Path.Combine(AppContext.BaseDirectory, "coreclr.dll")), Wanted());

    [Theory]
    [InlineData(0, 1)]
    [InlineData(1, 0)]
    public void The_one_of_another_build_is_refused(int build, int revision)
    {
        var other = new Version(s_version.Major, s_version.Minor, s_version.Build + build, s_version.Revision + revision);
        Dac search = Look(s_genuine);

        Assert.Null(search.Find(Wanted(other)));
        Assert.False(search.FoundUntrusted);            // it is genuine: only the wrong one
        Assert.Contains($"it has version {s_version}, not {other}", search.Reason);
    }

    [Fact]
    public void Without_a_version_only_the_very_file_is_accepted()
    {
        using var stream = File.OpenRead(s_genuine);
        var headers = new System.Reflection.PortableExecutable.PEHeaders(stream);
        int time = headers.CoffHeader.TimeDateStamp, size = headers.PEHeader!.SizeOfImage;
        var none = new Version(0, 0, 0, 0);

        using (DacFile? file = Look(s_genuine).Find(Wanted(none, new DacKey("mscordaccore.dll", time, size, IsOwn: true))))
            Assert.NotNull(file);
        Assert.Null(Look(s_genuine).Find(Wanted(none, new DacKey("mscordaccore.dll", time + 1, size, IsOwn: true))));
        Assert.Null(Look(s_genuine).Find(Wanted(none, new DacKey("mscordaccore.dll", time, size, IsOwn: false))));
        Assert.Null(Look(s_genuine).Find(Wanted(none)));
    }

    [Fact]
    public void The_cache_gives_only_what_was_put_there()
    {
        byte[] bytes = File.ReadAllBytes(s_genuine);
        string folder = Directory.CreateDirectory(Path.Combine(Cache, Convert.ToHexStringLower(SHA256.HashData(bytes)))).FullName;
        string cached = Path.Combine(folder, "mscordaccore.dll");
        File.WriteAllBytes(cached, bytes);

        using (DacFile? file = Look().Find(Wanted()))
            Assert.Equal("cache", file?.Origin);

        bytes[bytes.Length / 2] ^= 1;
        File.WriteAllBytes(cached, bytes);
        Dac search = Look();
        Assert.Null(search.Find(Wanted()));
        Assert.Contains("is not the file that was put there", search.Reason);
    }

    [Fact]
    public void A_file_that_is_missing_or_no_dll_is_refused()
    {
        Dac search = Look(Path.Combine(_folder, "nothing.dll"));
        Assert.Null(search.Find(Wanted()));
        Assert.False(search.FoundUntrusted);
        Assert.Contains("cannot read", search.Reason);

        AssertUntrusted(Look(Put("text.dll", "hello"u8.ToArray())), Wanted());
        AssertUntrusted(Look(Put("empty.dll", [])), Wanted());
    }

    [Fact]
    public void Downloads_need_permission_and_a_web_address()
    {
        Dac search = Look();
        Assert.Null(search.Find(Wanted()));
        Assert.Contains("downloads are off", search.Reason);

        search = Look("", @"\\server\share", "file:///C:/symbols");
        Assert.Null(search.Find(Wanted(null, new DacKey("mscordaccore.dll", 1, 1, true))));
        Assert.Contains("is not a web address", search.Reason);
    }

    [Theory]
    [InlineData("mscordaccore.dll", true)]
    [InlineData("mscordacwks_amd64_amd64_4.8.9363.00.dll", true)]
    [InlineData("mscordaccore_universal.dll", false)]
    [InlineData("..\\mscordaccore.dll", false)]
    [InlineData("mscordaccore/../x.dll", false)]
    [InlineData("mscordaccore.dll\n", false)]
    [InlineData("kernel32.dll", false)]
    public void Only_the_names_of_debugging_dlls_are_asked_for(string name, bool expected) =>
        Assert.Equal(expected, Dac.IsName(name));
}
