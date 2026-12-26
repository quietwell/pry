"""``clr_manage(action='actions')``: what each verb does, and what it cannot."""
from __future__ import annotations

from . import _assemblies, _jit, _objects
from ._common import MAX_READ, OPTIONS

_WHERE = "pid | path | sha256"

CLR_ACTION_HELP: dict[str, dict] = {
    "actions": {
        "one_liner": "this list; verb= gives the help of one verb",
        "key_args": "verb",
        "example": "clr_manage(action='actions', verb='stack')"},
    "runtimes": {
        "one_liner": "the .NET runtimes in a process or dump; start here. status says whether "
                     "one can be inspected: ready; dac_missing (Microsoft's debugging DLL of "
                     "exactly this build was not found; symbols.allow_download fetches it); "
                     "dac_untrusted (every one found lacks the signature that is asked for: "
                     "old .NET Framework builds such as 4.8.9032); unreadable (a part of its module "
                     "could not be read; other verbs then answer read_failed); unsupported "
                     "(NativeAOT, .NET Framework before 4, and a 32-bit program in a dump that "
                     "dump_manage wrote); reason says why. A ready one with a reason has not "
                     "started: nothing is in it. listed_as: the program's module list "
                     "has another name for it, or none (''), and it was found in the memory. "
                     "no_clr says what was looked at: a program can change its module list. While a "
                     "program is still starting, the other verbs can answer clr_starting for a "
                     "runtime that is ready: call again. version is that of the runtime's file: "
                     "10.0.1626.57010 is .NET 10.0.16. A program can have several runtimes: "
                     "pass the row's index as runtime= to the other verbs. The first call on "
                     "a process takes longest: it may have to download the debugging DLL",
        "key_args": _WHERE + ", timeout_s, options, name",
        "options": MAX_READ,
        "example": "clr_manage(action='runtimes', pid=4321)"},
    "modules": {
        "one_liner": "the assemblies a runtime has loaded, also those that never were a file "
                     "(in_memory: loaded from bytes; dynamic: built at run time) and those "
                     "that no list of Windows modules shows. in_memory is null when it cannot "
                     "be told, as for the assemblies of a single-file program, which look the "
                     "same as hidden ones. assembly_name: what the assembly calls itself, where "
                     "that differs from name (merged or hidden programs); module= takes it too. "
                     "kind 'unloaded': its AppDomain is gone, and only the "
                     "runtime's record is left. For types and methods of one pass its base and "
                     "size to bin_manage(action='dotnet', pid=4321, address='0x7ff9a1b20000', "
                     "size=40960); where layout is 'flat' or in_memory is true, save it with "
                     "dump_assembly first",
        "key_args": _WHERE + ", runtime, filter, limit",
        "options": MAX_READ,
        "example": "clr_manage(action='modules', pid=4321, filter={'in_memory': true})"},
    "method_at": {
        "one_liner": "code address -> .NET method, type, module, token and IL offset; one row "
                     "per address (at most 1024), in input order. status: method; jit_helper "
                     "(a routine of the runtime, or with a note one of its nameless small pieces "
                     "of code); not_managed (in no function of .NET, also in "
                     "the room behind the end of one); unknown (it could not be told, so nothing "
                     "is claimed: memory could not be read, or note says why). note also says "
                     "why names are missing. compilation: jit, or made in advance: r2r (.NET) or "
                     "ngen (.NET Framework). native_start, native_size and offset are those of "
                     "the code at the address, also when .NET has replaced it since: jit_snapshot "
                     "has the code that calls go to now (current=true). They are null at the "
                     "entry of a method, a stub that leads to its code. il_offset is null in "
                     "replaced code, in r2r code that the program has not used yet, and where "
                     ".NET has none, as at the start and end of a method. kind 'dynamic': made at "
                     "run time, or a stub, so it has no type; 'unloaded': its assembly is gone",
        "key_args": _WHERE + ", address | addresses, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='method_at', pid=4321, "
                   "addresses=['0x7ff9a1b2c3d4', '0x7ff9a1b2d000'])"},
    "threads": {
        "one_liner": "the .NET threads: Windows thread id, managed id, whether alive, locks "
                     "held (always null on .NET 10), current exception. exception differs by "
                     "runtime: on .NET Framework it is the last one the thread threw, even "
                     "if handled long ago; on .NET 10 it is there only while its catch "
                     "block runs. message '' means that it was thrown without a text, null "
                     "that the text could not be read. stable=false: the thread ran on "
                     "meanwhile. Rows with alive=false have ended; kind 'ended' means that the "
                     "runtime has not noticed yet. In a live process this suspends each "
                     "thread for a moment, as stack does",
        "key_args": _WHERE + ", runtime, filter",
        "options": MAX_READ,
        "example": "clr_manage(action='threads', pid=4321)"},
    "stack": {
        "one_liner": "the .NET call stacks, innermost frame first, of one thread (tid=) or of "
                     "all. Native frames are not shown, and threads without .NET frames are "
                     "left out. In a live process each thread is read while it runs: "
                     "stable=true means it was at the same place before and after, so its "
                     "stack is right; with stable=false frames may be missing or from another "
                     "moment. To read its registers, each thread of the process is suspended "
                     "for a moment, twice per call. In a dump stable is always true. During "
                     "exception handling the frames of the throw can still be listed. "
                     "summary.ended_tids: threads that have just ended, so without rows. A "
                     "page has 256 rows at most; the pages of one list belong together",
        "key_args": _WHERE + ", tid, max_frames, runtime",
        "options": MAX_READ,
        "example": "clr_manage(action='stack', pid=4321, tid=5678)"},
    "heap_stat": {
        "one_liner": "how many objects of each type are on the .NET heap and their bytes, most "
                     "bytes first; totals are in summary. Garbage that was not collected yet "
                     "counts too. In a live process objects come and go during the count: for "
                     "numbers of one moment use a dump (next names the calls when a count is "
                     "cut short). A page has 256 rows at most; the pages of one count belong "
                     "together. options.min_count hides rare types: leave it out when you look "
                     "for one with filter=. type is null where kind says why: 'dynamic' (its "
                     "methods were made at run time) or 'unloaded' (its assembly is gone, "
                     "objects are left)",
        "key_args": _WHERE + ", filter, options, limit, runtime",
        "options": OPTIONS["heap_stat"],
        "example": "clr_manage(action='heap_stat', path='dumps/app.dmp', filter='MyApp.')"},
    **_objects.HELP,
    **_assemblies.HELP,
    **_jit.HELP,
    "close": {
        "one_liner": "end the helper of one process (pid=) or dump (path= | sha256=), or of all "
                     "processes of this view. Needed only to delete or replace a dump file: "
                     "its helper keeps it open until ten idle minutes have passed. Helpers are "
                     "shared between chats and start again by themselves",
        "key_args": "pid | path | sha256, name",
        "example": "clr_manage(action='close', path='dumps/app.dmp')"},
}
