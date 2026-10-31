"""Synthetic network sink for the detonation chamber.

The sinkhole has no upstream interface, forwarding path or internet route
(DET-05). It answers supported DNS A queries locally (pointing every name at
itself) and records HTTP requests with full bounded-body canary scanning
(DET-06). It is the only service a candidate may reach, on the internal network.
"""
