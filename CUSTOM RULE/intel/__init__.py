"""TITAN <-> OpenCTI live threat-intel bridge.

Self-contained and optional (off unless OPENCTI_URL + OPENCTI_TOKEN are set):

  inbound   OpenCTI Live Stream (SSE) -> IocStore -> indicator matches on the
            watcher's live events -> normal TITAN alerts (evidence + toast).
  outbound  alerts.jsonl -> STIX 2.1 sightings / observed-data -> OpenCTI
            TAXII Push collection.

The watcher talks to it through IntelBridge only (bridge.py); nothing else in
TITAN depends on this package.
"""
from intel.bridge import IntelBridge

__all__ = ["IntelBridge"]
