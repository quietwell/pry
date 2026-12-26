using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using Xunit;

namespace Pry.ClrHost.Tests;

public class SourceTests
{
    private static string[] Sources { get; } = Directory
        .EnumerateFiles(Path.Combine(Programs.Root, "clrhost", "src"), "*.cs", SearchOption.AllDirectories)
        .Where(f => !f.Contains(@"\obj\", StringComparison.Ordinal) && !f.Contains(@"\bin\", StringComparison.Ordinal)).ToArray();

    /// <summary>Contract C7: code of the target must never run in the helper, nor a file that was not checked.</summary>
    [Theory]
    [InlineData("Assembly.Load")]                   // also LoadFrom and LoadFile
    [InlineData("Assembly.UnsafeLoad")]
    [InlineData("Assembly.ReflectionOnlyLoad")]
    [InlineData("AssemblyLoadContext")]
    [InlineData("Activator.CreateInstance")]
    [InlineData("NativeLibrary")]
    [InlineData("LoadLibrary")]
    [InlineData("Process.Start")]
    public void Nothing_loads_or_starts_code(string what)
    {
        // A member of an interface of ClrMD, which has to be there: it reads where the target has its own one.
        const string Reads = "GetAssemblyLoadContextAddress";
        string[] found = Sources.Where(f => File.ReadAllText(f).Replace(Reads, "", StringComparison.Ordinal).Contains(what, StringComparison.Ordinal))
            .Select(f => Path.GetFileName(f)).ToArray();

        Assert.Equal(what == "Activator.CreateInstance" ? ["OpTable.cs"] : [], found);
    }

    [Theory]
    [InlineData("VerifyDacOnWindows")]
    [InlineData("DacSignatureVerificationOverride")]
    [InlineData("ignoreMismatch: true")]
    public void Nothing_turns_a_check_of_the_debugging_dll_off(string what) =>
        Assert.DoesNotContain(Sources, f => File.ReadAllText(f).Contains(what, StringComparison.Ordinal));

    [Fact]
    public void All_the_sources_are_looked_at_and_this_is_the_bitness_that_was_asked_for()
    {
        Assert.Contains(Sources, f => f.EndsWith("OpTable.cs", StringComparison.Ordinal));
        Assert.True(Sources.Length > 20);
        Assert.EndsWith(RuntimeInformation.ProcessArchitecture == Architecture.X86 ? "win-x86" : "win-x64",
                        AppContext.BaseDirectory.TrimEnd('\\'));
    }
}
