using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Runtime;
using Microsoft.Diagnostics.Runtime.DataReaders.Implementation;

namespace Pry.ClrHost;

/// <summary>
/// A process dump, read through ClrMD's own reader. This one adds the account of what the dump lacks, and
/// takes the folders off the module names, which would lead ClrMD to files on this PC.
/// </summary>
internal sealed class DumpReader(IDataReader dump) : TargetReader
{
    public override string DisplayName => dump.DisplayName;

    public override Architecture Architecture => dump.Architecture;

    public override int ProcessId => dump.ProcessId;

    public override IEnumerable<uint> EnumerateOSThreadIds() =>
        (dump as IThreadReader)?.EnumerateOSThreadIds() ?? [];

    public override ulong GetThreadTeb(uint osThreadId) => (dump as IThreadReader)?.GetThreadTeb(osThreadId) ?? 0;

    protected override IEnumerable<TargetModule> ListModules() =>
        dump.EnumerateModules().Select(m => new TargetModule(m.ImageBase, RuntimeNames.Leaf(m.FileName)));

    protected override bool TryGetContext(uint threadId, Span<byte> context) =>
        dump.GetThreadContext(threadId, 0, context);

    protected override int ReadPrefix(ulong address, Span<byte> buffer) => dump.Read(address, buffer);
}
