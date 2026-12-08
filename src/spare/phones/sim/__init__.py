"""Simulated phones for dev networks: the same agent protocol and transport as real phones, a software trust
anchor (the Spare simulation CA) and a rendered screen.

* ``agent``     :class:`SimAgent`, the reference implementation of the agent protocol
* ``keystore``  the persistent software ``K_id``
* ``screen``    :class:`SimScreen`, the rendered Android-like UI
* ``ui``        layout and rendering primitives of the screen
* ``phone``     :class:`SimPhone` (a :class:`~spare.phones.transport.PhoneTransport`) and :func:`build_sim_phones`
"""

from ...protocol.jobs import check_page_texts  # re-export: the check page the simulated browser renders
from .agent import AGENT_VERSION, Clock, SimAgent, SimAgentError, SystemClock, derive_serial
from .keystore import KeyStoreError
from .phone import SimPhone, SimPhoneError, SimPhoneTimeouts, build_sim_phones
from .screen import SimScreen

__all__ = [
    "AGENT_VERSION",
    "Clock",
    "KeyStoreError",
    "SimAgent",
    "SimAgentError",
    "SimPhone",
    "SimPhoneError",
    "SimPhoneTimeouts",
    "SimScreen",
    "SystemClock",
    "build_sim_phones",
    "check_page_texts",
    "derive_serial",
]
