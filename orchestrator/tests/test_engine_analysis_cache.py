"""What the engine actions keep in memory between calls is bounded by size:
an analysis of a kernel image is about 1.4 GB, so a few of them may not stay
alive just because the cache holds a number of entries."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pry.analysis import engine
from pry.mcp.tools import bin_engine as be

VIEW = SimpleNamespace(base_va=0x140000000)


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    """An "image" is its instruction count; the limit is 1000 of them."""
    monkeypatch.setattr(be, "_ANALYSIS_CACHE", be.OrderedDict())
    monkeypatch.setattr(be, "_AJOBS", be.OrderedDict())
    monkeypatch.setattr(be, "_ANALYSIS_CACHE_INSNS", 1000, raising=False)
    monkeypatch.setattr(
        engine, "analyze_image",
        lambda view, *, budget: SimpleNamespace(insns_decoded=budget))


def _analyze(name: str, insns: int, *, job: bool = False):
    """Cache an analysis of *insns* instructions; with *job*, as a finished
    background job would also hold it."""
    a, _ = be._cached_analysis(name.encode(), VIEW, insns)
    if job:
        be._AJOBS[name] = {"status": "ready", "analysis": a}
    return a


def _held() -> list[int]:
    held = {id(a): a for a in be._ANALYSIS_CACHE.values()}
    held.update((id(j["analysis"]), j["analysis"]) for j in be._AJOBS.values()
                if j["analysis"] is not None)
    return sorted(a.insns_decoded for a in held.values())


def test_big_results_do_not_pile_up_in_the_cache_or_the_jobs():
    for name in ("k1", "k2", "k3"):
        _analyze(name, 700, job=True)
    assert _held() == [700]
    assert [j["analysis"] is not None for j in be._AJOBS.values()] == \
        [False, False, True]


def test_the_newest_result_is_kept_whatever_its_size():
    _analyze("small", 10, job=True)
    _analyze("huge", 5000, job=True)
    assert _held() == [5000]
    assert be._cached_analysis(b"huge", VIEW, 5000)[1], "not served from cache"


def test_small_images_are_cached_by_count_as_before():
    for n in range(be._ANALYSIS_CACHE_CAP + 1):
        _analyze(f"s{n}", 10 + n)
    assert _held() == [11 + n for n in range(be._ANALYSIS_CACHE_CAP)]


def test_a_finished_job_keeps_its_result_while_it_fits():
    """Small inline calls after a background job push it out of the cache,
    never out of the job."""
    _analyze("driver", 600, job=True)
    for n in range(be._ANALYSIS_CACHE_CAP + 1):
        _analyze(f"s{n}", 10)
    assert be._AJOBS["driver"]["analysis"] is not None


def test_what_fits_beside_a_big_result_stays():
    _analyze("kernel", 900)
    _analyze("small", 50)
    _analyze("other", 800)
    assert _held() == [50, 800]
