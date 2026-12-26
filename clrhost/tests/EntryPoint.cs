using System.IO;
using System.Linq;

namespace Pry.ClrHost.Tests;

/// <summary>
/// This program is the helper with one more call, see <see cref="Probe"/>: the way from inside to prove what the helper
/// cannot do. The tests start it; the helper that is shipped has nothing of it.
/// </summary>
internal static class EntryPoint
{
    public const string Helper = "helper", Nothing = "nothing";

    /// <param name="args">
    /// "helper"; full paths that it will have to read; and the steps that are to fail as if Windows had refused them.
    /// </param>
    private static int Main(string[] args)
    {
        if (args is not [Helper, .. string[] rest])
            return 0;
        var confinement = new Hindered(rest);
        return Program.Run(confinement, rest.Where(Path.IsPathFullyQualified).ToArray(), new Probe(confinement));
    }

    private sealed class Hindered(string[] refused) : Confinement
    {
        private bool MayDo(string step) => System.Array.IndexOf(refused, step) < 0;

        protected override bool Set(Policy policy, uint flags) => MayDo(policy.ToString()) && base.Set(policy, flags);

        protected override bool LowerIntegrity() => MayDo(nameof(LowerIntegrity)) && base.LowerIntegrity();

        protected override bool FilesHaveRights() => MayDo(nameof(FilesHaveRights)) && base.FilesHaveRights();

        protected override bool DropPrivileges() => MayDo(nameof(DropPrivileges)) && base.DropPrivileges();
    }
}
