using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using Xunit;

namespace Pry.ClrHost.Tests;

/// <summary>
/// What the helper cannot do, tried from inside: <see cref="EntryPoint"/> is the helper with a call for that. Each
/// attempt is made here as well, where nothing is confined, to see that it is the confinement that it fails at.
/// </summary>
public class ConfinementTests
{
    private const int Low = 0x1000;
    private const long ChangeNotify = 23;           // to reach a file below a folder that is closed to the user
    private const string Denied = "error 5", ChildBlocked = "error 367";

    private static string Exe { get; } = Path.Combine(AppContext.BaseDirectory, "pry-clrhost-tests.exe");

    private static string SystemDll { get; } = Path.Combine(Environment.SystemDirectory, "version.dll");

    private static HelperProcess Start(params string[] refused) => new(null, Exe, [EntryPoint.Helper, .. refused]);

    private static JsonElement Ask(HelperProcess helper, string what, string path = "", int id = 0, uint access = 0) =>
        helper.Call("probe", new { what, path, id, access }, 20_000)!.Value.GetProperty("data");

    private static string Error(HelperProcess helper, string what, string path = "", int id = 0, uint access = 0) =>
        Ask(helper, what, path, id, access).GetProperty("error").GetString()!;

    private static string[] NotInForce(HelperProcess helper) =>
        helper.Hello.GetProperty("not_in_force").EnumerateArray().Select(e => e.GetString()!).ToArray();

    /// <summary>A drive with FAT or exFAT has no rights, so nothing protects the files on it. The helper says so.</summary>
    private static string[] ForThisDrive => Confinement.HasRights(Exe) ? [] : ["file_rights"];

    [Fact]
    public void All_of_it_is_in_force_and_told()
    {
        using HelperProcess helper = Start();

        Assert.Equal(ForThisDrive, NotInForce(helper));
        JsonElement self = Ask(helper, "self");
        Assert.Equal(Low, self.GetProperty("integrity").GetInt32());
        Assert.Equal([ChangeNotify], self.GetProperty("privileges").EnumerateArray().Select(e => e.GetInt64()));
        Assert.Contains($"-{helper.Id}-", self.GetProperty("folder").GetString());
        Assert.Contains("(ML;OICI;NW;;;LW)", self.GetProperty("label").GetString());

        Assert.True(Attempts.Integrity() > Low);
        Assert.True(Attempts.Privileges().Length > 1);
    }

    [Fact]
    public void It_writes_only_in_its_own_folder()
    {
        using HelperProcess helper = Start();
        string[] places =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Path.GetTempPath(),
            .. ForThisDrive.Length == 0 ? [AppContext.BaseDirectory] : Array.Empty<string>(),       // beside its own program
        ];
        foreach (string place in places)
        {
            Assert.Equal("", Attempts.MayWrite(place));         // the folders of the user: these tests leave nothing there
            Assert.Equal(Denied, Error(helper, "may write", place));
            Assert.StartsWith("UnauthorizedAccessException", Error(helper, "write", place));
        }
        Assert.Equal("", Error(helper, "write"));
    }

    [Fact]
    public void It_cannot_change_the_settings_of_the_user()
    {
        using HelperProcess helper = Start();
        Assert.Equal("", Attempts.OpenSettings());
        Assert.Equal(Denied, Error(helper, "settings"));
    }

    [Fact]
    public void It_starts_no_program()
    {
        using HelperProcess helper = Start();
        Assert.Equal("", Attempts.Start(Exe));
        Assert.Equal(ChildBlocked, Error(helper, "start"));
    }

    /// <summary>This process stands for pry: it started the helper, and has the same user.</summary>
    [Theory]
    [InlineData(Attempts.WriteMemory)]
    [InlineData(Attempts.ReadMemory)]
    [InlineData(Attempts.TakeHandles)]
    [InlineData(Attempts.StartThread)]
    public void It_opens_neither_pry_nor_another_helper(uint access)
    {
        using HelperProcess helper = Start(), other = Start();
        foreach (int id in (int[])[Environment.ProcessId, other.Id])
        {
            Assert.Equal("", Attempts.OpenProcess(id, access));
            Assert.Equal(Denied, Error(helper, "process", id: id, access: access));
        }
    }

    [Fact]
    public void It_cannot_take_its_rights_back()
    {
        using HelperProcess helper = Start();
        Assert.Equal("", Attempts.OpenOwnToken());
        Assert.Equal(Denied, Error(helper, "token"));
    }

    /// <summary>docs/CLR.md says so. If one of these ever fails, that text can promise more.</summary>
    [Fact]
    public void It_still_reads_files_reaches_the_network_and_can_end_programs()
    {
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        using HelperProcess helper = Start();
        Assert.Equal("", Error(helper, "read", typeof(ConfinementTests).Assembly.Location));
        Assert.Equal("", Error(helper, "connect", id: ((IPEndPoint)server.LocalEndpoint).Port));
        // Integrity keeps it from writing to others, and Windows does not count this as writing. It only asks for the right.
        Assert.Equal("", Error(helper, "process", id: Environment.ProcessId, access: Attempts.End));
    }

    [Fact]
    public void When_the_debugging_dll_is_loaded_none_of_its_own_folder_loads_any_more()
    {
        using HelperProcess helper = Start();
        Assert.Equal("", Error(helper, "copy and load", SystemDll));        // as ClrMD does it

        Error(helper, "close");

        Assert.NotEqual("", Error(helper, "copy and load", SystemDll));
        Assert.Equal("", Error(helper, "load", SystemDll));
    }

    /// <summary>Where the user can reach the drives of this PC as shares; many cannot.</summary>
    private static bool HasShares => Attempts.Load(OnShare(SystemDll)) == "";

    [Fact]
    public void No_dll_loads_from_another_pc()
    {
        if (!HasShares)
            return;
        string share = OnShare(SystemDll);
        Assert.True(Confinement.IsRemote(share));
        // Low integrity alone keeps it from every file there, so this is only seen without that.
        using HelperProcess helper = Start("LowerIntegrity"), other = Start("LowerIntegrity", "Images"), low = Start();
        Assert.Equal("", Error(helper, "read", share));
        Assert.NotEqual("", Error(helper, "load", share));
        Assert.Equal("", Error(helper, "load", SystemDll));
        Assert.Equal("", Error(other, "load", share));
        Assert.NotEqual("", Error(low, "read", share));
    }

    /// <summary>Its own DLLs are there then, too.</summary>
    [Fact]
    public void A_helper_that_is_itself_on_a_share_works_and_tells()
    {
        if (!HasShares)
            return;
        using var helper = new HelperProcess(null, OnShare(Exe), [EntryPoint.Helper]);
        Assert.Equal(["low_integrity", "no_remote_images"], NotInForce(helper));
        Assert.Equal("bad_arg", helper.Call("modules", new { runtime = 0 }, 20_000)!.Value.GetProperty("kind").GetString());
        Assert.Equal("", Error(helper, "write"));
        Assert.Equal("", Error(helper, "copy and load", SystemDll));
    }

    [Fact]
    public void What_it_needs_on_a_share_it_can_read_and_it_tells()
    {
        if (!HasShares)
            return;
        string file = OnShare(Exe), folder = OnShare(Environment.SystemDirectory);
        foreach (string needed in (string[])[file, folder])
        {
            using HelperProcess helper = Start(SystemDll, needed);
            Assert.Equal(["low_integrity"], NotInForce(helper));
            Assert.Equal("", Error(helper, "read", OnShare(SystemDll)));
            Assert.NotEqual("", Error(helper, "load", OnShare(SystemDll)));
            Assert.DoesNotContain(";LW)", Ask(helper, "self").GetProperty("label").GetString());
        }
        // Neither does what is on this PC keep it from going down, nor what is not there.
        using HelperProcess usual = Start(SystemDll, Environment.SystemDirectory, OnShare(Exe + ".none"), @"Q:\none\at\all");
        Assert.Equal(ForThisDrive, NotInForce(usual));
    }

    private static string OnShare(string path) => $@"\\localhost\{path[0]}${path[2..]}";

    [Fact]
    public void A_file_of_this_pc_is_not_remote() => Assert.False(Confinement.IsRemote(Exe));

    [Fact]
    public void Only_some_drives_have_rights()
    {
        string format = new DriveInfo(Exe).DriveFormat;
        Assert.Equal(format is "NTFS" or "ReFS", Confinement.HasRights(Exe));
        Assert.False(Confinement.HasRights(@"\\.\NUL"));            // what tells nothing has none
        Assert.False(Confinement.HasRights(Exe + ".none"));
    }

    /// <summary>An old Windows, or a rule of the company. The helper has to work, and to tell.</summary>
    [Theory]
    [InlineData("DropPrivileges", "no_privileges")]
    [InlineData("LowerIntegrity", "low_integrity")]
    [InlineData("FilesHaveRights", "file_rights")]
    [InlineData("ChildProcess", "no_child_processes")]
    [InlineData("ExtensionPoints", "no_extension_points")]
    [InlineData("HandleChecks", "handle_checks")]
    [InlineData("Images", "no_remote_images")]
    public void What_windows_refuses_is_told_and_the_rest_is_in_force(string step, string name)
    {
        using HelperProcess helper = Start(step);

        // Without low integrity the rights of the files do not matter.
        Assert.Equal((step == "LowerIntegrity" ? [name] : ForThisDrive.Append(name)).Distinct().Order(), NotInForce(helper).Order());
        JsonElement self = Ask(helper, "self");
        Assert.Equal(step == "LowerIntegrity", self.GetProperty("integrity").GetInt32() != Low);
        Assert.Equal(step == "DropPrivileges", self.GetProperty("privileges").GetArrayLength() > 1);
        // Else a program of low integrity could give a DLL to a helper that is above it.
        Assert.Equal(step == "LowerIntegrity", !self.GetProperty("label").GetString()!.Contains(";LW)", StringComparison.Ordinal));
        Assert.Equal(step == "ChildProcess", Error(helper, "start") == "");
        Assert.Equal("", Error(helper, "write"));
        Assert.Equal("bad_arg", helper.Call("modules", new { runtime = 0 }, 20_000)!.Value.GetProperty("kind").GetString());
    }

    [Fact]
    public void The_shipped_helper_has_no_such_call()
    {
        Assert.DoesNotContain("probe", new OpTable().Names);
        using var helper = new HelperProcess();
        Assert.Equal(ForThisDrive, NotInForce(helper));
        Assert.Contains("unknown op", helper.Call("probe", new { what = "self" }, 20_000)!.Value.GetProperty("error").GetString());
    }

    // --------------------------------------------------------- files for pry ----

    private static JsonElement Piece(Helper helper, string sha256, int from) =>
        helper.Call("file_piece", new { sha256, from }).GetProperty("data");

    [Fact]
    public void A_large_file_is_handed_over_in_pieces()
    {
        byte[] file = RandomNumberGenerator.GetBytes(Ops.FilePiece.MaxLength * 2 + 5);
        using var helper = new Helper();
        helper.Session.Made = ("ab", file);
        var got = new MemoryStream();
        while (got.Length < file.Length)
        {
            Assert.NotNull(helper.Session.Made);
            JsonElement piece = Piece(helper, "ab", (int)got.Length);
            Assert.Equal(file.Length, piece.GetProperty("size").GetInt32());
            got.Write(piece.GetProperty("bytes").GetBytesFromBase64());
        }
        Assert.Equal(file, got.ToArray());
        Assert.Null(helper.Session.Made);           // it is large, and nobody asks again
    }

    [Theory]
    [InlineData("cd", 0)]
    [InlineData("", 0)]
    [InlineData("ab", -1)]
    [InlineData("ab", 3)]
    [InlineData("ab", int.MaxValue)]
    public void What_is_not_there_is_not_handed_over(string sha256, int from)
    {
        using var helper = new Helper();
        helper.Session.Made = ("ab", [1, 2, 3]);
        Assert.Empty(Piece(helper, sha256, from).EnumerateObject());
    }

    /// <summary>The first call after the one that opened the target: until then a debugging DLL may still have to load.</summary>
    [Fact]
    public void Without_a_target_nothing_is_closed()
    {
        int closed = 0;
        using var folder = new PrivateFolder();
        using var session = new Session(new FakeMemory(), folder, () => closed++);
        for (int i = 0; i < 3; i++)
            session.Begin(default);
        Assert.Equal(0, closed);
    }
}

[Collection(OnPrograms.Name)]
public sealed class LoadedTests(RunningPrograms programs)
{
    public static TheoryData<string> Variants => [.. Programs.Variants];

    [Variants]
    [MemberData(nameof(Variants))]
    public void No_dll_loads_after_the_call_that_opened_the_target(string variant)
    {
        RunningProgram program = programs[variant];
        int closed = 0;
        using var folder = new PrivateFolder();
        using var session = new Session(new ProgramMemory(program), folder, () => closed++);
        var calls = new Calls(session);

        JsonElement answer = Call(calls, "open", program.LiveArgs());
        Assert.True(Helper.IsComplete(answer), answer.ToString());
        Assert.Equal(0, closed);
        for (int i = 0; i < 3; i++)
            Assert.True(Helper.IsComplete(Call(calls, "modules", new { runtime = 0 })));
        Assert.Equal(1, closed);
    }

    private static JsonElement Call(Calls calls, string op, object args) => JsonDocument.Parse(
        calls.Answer(JsonSerializer.SerializeToUtf8Bytes(new { op, args }), default)).RootElement;
}
