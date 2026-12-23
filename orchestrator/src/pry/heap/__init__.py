"""The Windows heaps of an x64 process, from plain memory reads: nothing is
injected and the target is not stopped.

:mod:`offsets` takes the layouts from the target's ntdll PDB, :mod:`nt` and
:mod:`segment` walk the two heap kinds, :mod:`inventory` lists the heaps and
their blocks, :mod:`attribute` names the block an address lies in."""
from __future__ import annotations
