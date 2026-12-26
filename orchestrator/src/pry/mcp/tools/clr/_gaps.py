"""What an answer lacks and why: one sentence per reason.

The helper counts in ``gaps`` why something is missing. Each reason has its own
remedy, so each has its own coverage limit and its own sentence here; the calls
that go with them are in :meth:`Look.next_steps`.

The verbs about objects have two more words for doubt, because the garbage collector
moves objects while they are read. ``moving_objects``: what an answer was read from
changed in every try, so it is not told (rows have kind 'unstable'). ``text_in_windows``:
a control has handed its text to Windows, so the program does not have it."""
from __future__ import annotations

from typing import Any

# the helper cannot tell these two apart
_LOST = ("either the program has destroyed it, as protectors do, and then a dump lacks it, too, "
         "or this view may not read it, and then the other one (kernel or user) perhaps can")

# reason in ``gaps`` -> (coverage limit, for a process, for a dump)
REASONS: dict[str, tuple[str, str, str]] = {
    "refused": (
        "unreadable_memory",
        "{n} part(s) of the memory could not be read, and null may stand for one of them: a "
        "running process frees memory meanwhile, so call again",
        "{n} part(s) of the memory are not in the dump, and null may stand for one of them: "
        "take one with full memory, as dump_manage(action='process_snapshot') does by default"),
    "metadata": (
        "unreadable_metadata",
        "the metadata of a module could not be read ({n} time(s)): call again. If that "
        f"stays so, {_LOST}",
        "the dump lacks the metadata of a module ({n} time(s)): take one with full memory, "
        "as dump_manage(action='process_snapshot') does by default. If this is one, the "
        "program had most likely destroyed the metadata, and another dump lacks it, too"),
    "gc": (
        "gc_running",
        "a garbage collection is moving the objects right now: call again in a moment",
        "a garbage collection was running when the dump was taken: take another one"),
    "inconsistent": (
        "inconsistent_data",
        "{n} structure(s) did not add up, because they changed meanwhile or are damaged: "
        "call again. If that does not help, a dump holds them as they are at one moment",
        "{n} structure(s) do not add up: the dump is damaged, or was taken while they "
        "changed. Take another one"),
    "cut": (
        "row_cap",
        "the answer is full: the rows after the last one are left out",
        "the answer is full: the rows after the last one are left out"),
    "unsupported": (
        "not_supported",
        "{n} thing(s) are of a kind that this tool cannot read; note says why. As a rule "
        "neither another call nor a dump changes that",
        "{n} thing(s) are of a kind that this tool cannot read; note says why. As a rule "
        "another dump does not change that"),
}
A_MOMENT_S = 1.0          # after which what is still missing is taken for lost


class Lasting(str):
    """Why something is missing, when another call does not change that."""


def lost_metadata(count: int, seconds: float) -> Lasting:
    """What to say when the same was missing so long ago."""
    return Lasting(
        f"the metadata of a module cannot be read ({count} time(s)), and the same was missing "
        f"{seconds:.0f} s ago, so more calls do not help: {_LOST}")


# the limits that stand for memory which did not give what it should
HOLES = {REASONS[reason][0] for reason in ("refused", "metadata", "gc", "inconsistent")}
UNSUPPORTED = REASONS["unsupported"][0]

MOVING = "moving_objects"
IN_WINDOWS = "text_in_windows"
HOLD_STILL = ("call again, or stop the process for the moment with process_manage("
              "action='suspend') (if it is stopped already, in the middle of a garbage "
              "collection, let it run and stop it again), or inspect a dump")

_ENDED = ("a part of the metadata of a module could not be read. For each name in there, "
          "Microsoft's debugging DLL takes as much memory as all of it has, on pry's PC, so the "
          "call was ended early")
# the helper ended the call, by whether the target is a process
HELPER_MEMORY = {
    True: f"{_ENDED}: call again, for the page may be there then, or use a dump with full memory",
    False: f"{_ENDED}: take a dump with full memory, as "
           "dump_manage(action='process_snapshot') does by default"}


def ended_again(seconds: float) -> Lasting:
    """What to say when the helper has ended the same call for the same reason so long ago."""
    return Lasting(f"{_ENDED}. The same was missing {seconds:.0f} s ago, so more calls do "
                   f"not help: {_LOST}")


# what may be missing when the look itself was not complete
_LACKS = {
    "runtimes": "another runtime may be there",
    "modules": "modules may be missing",
    "method_at": "the addresses with status 'unknown' may belong to a method",
    "threads": "threads may be missing, and exception=null may only mean that it could "
               "not be read",
    "stack": "frames or whole threads may be missing",
    "heap_stat": "objects are missing, so the counts are too low",
}
# limits of the list, or of the names in it; what was counted is right
_OF_THE_LIST = {"row_cap", "min_count", "max_frames", "ngen_not_listed"}
_OF_THE_NAMES = {"unreadable_metadata", "names_missing"}
# the same call may give more a moment later
AGAIN = {*HOLES, MOVING, "runtimes_incomplete", "code_not_read", "helper_memory"}
# a dump, which is of one moment, may give what a running process does not
BY_DUMP = {"read_budget", "timeout", "inconsistent_data", MOVING, "helper_memory"}


def another_call_helps(limits: dict[str, str]) -> bool:
    return any(slug in AGAIN and not isinstance(why, Lasting) for slug, why in limits.items())


def a_dump_helps(limits: dict[str, str]) -> bool:
    return any(slug in BY_DUMP and not isinstance(why, Lasting) for slug, why in limits.items())


def gaps_of(result: dict[str, Any]) -> dict[str, int]:
    """How often something is missing in this RESULT, by reason. A reason that is
    new here counts as refused: missing it is, whatever the cause."""
    found: dict[str, int] = {}
    for reason, count in result["gaps"].items():
        known = reason if reason in REASONS else "refused"
        found[known] = found.get(known, 0) + count
    return {reason: found[reason] for reason in REASONS if found.get(reason)}


def lacks(action: str, limits: dict[str, str], usual: str = "") -> str:
    """What the answer may lack, in a few words. ``usual``: if the verb is none of
    the above."""
    parts = []
    # without its metadata a module has no names; other verbs lack more than that
    if limits.keys() - _OF_THE_LIST - (_OF_THE_NAMES if not usual else {"names_missing"}):
        parts.append(usual or _LACKS[action])
    if limits.keys() & _OF_THE_NAMES:
        parts.append("names may be null")
    if "ngen_not_listed" in limits:
        parts.append("the code of NGEN images is not listed")
    if "max_frames" in limits:
        parts.append("stacks go on")
    if limits.keys() & {"row_cap", "min_count"}:
        parts.append("rows are missing from the list" if action != "heap_stat" else
                     "types are missing from the list" if parts else
                     "types are missing from the list; the totals are right")
    return "; ".join(parts)
