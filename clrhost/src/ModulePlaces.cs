using System.Collections.Generic;
using System.Linq;
using Microsoft.Diagnostics.Runtime;

namespace Pry.ClrHost;

/// <summary>
/// Where the modules of a runtime lie, as it was read in this call.
/// <para>
/// ClrMD reads that once and stays with what it got. If something was refused then, a module is not in its list, or has no
/// place, and whoever asks later sees no refused read. So this remembers it: that an address is in none of the modules
/// means something only while <see cref="IsWhole"/>.
/// </para>
/// </summary>
/// <param name="Images">Those that are mapped as images, so that there can be machine code in them.</param>
/// <param name="Bases">Where all of them start, also those whose size cannot be told: .NET Framework takes that from their headers.</param>
/// <param name="IsWhole">Whether nothing was missing, neither in the list nor in what there is to know about each module.</param>
internal sealed record ModulePlaces((ulong Start, ulong End, ClrModule Module)[] Images, IReadOnlySet<ulong> Bases, bool IsWhole)
{
    public ClrModule? At(ulong address) => Images.FirstOrDefault(m => address >= m.Start && address < m.End).Module;
}
