"""Known detection rules (Sigma, Wazuh, TITAN JSON) running on TITAN's live events.

TITAN's own detection is behavioural: it watches what programs do. This
package adds the community's known-bad patterns on top, without touching the
behavioural engine:

    views.py       how a TITAN event looks to a Sigma/Wazuh rule ("what TITAN watches")
    model.py       compiled predicate tree, matching, pre-filter anchors
    sigma.py       Sigma YAML compiler
    wazuh.py       Wazuh XML compiler (parent chains resolved)
    titan_json.py  TITAN's simple bulk format
    packs.py       rule packs on disk + the import "universal connector"
    engine.py      live matching with cooldowns and caps (quiet alerts)
    fetch.py       download only the Windows rules TITAN can use
    __main__.py    CLI: import / fetch / watched / test
"""
from knownrules.engine import KnownRuleEngine

__all__ = ["KnownRuleEngine"]
