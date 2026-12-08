"""Spare phones: the :class:`~spare.phones.transport.PhoneTransport` interface and its implementations.

* ``transport``     the interface a miner host drives (real and simulated phones alike)
* ``agent_client``  pipelined JSON-lines client for the on-phone agent protocol, plus an in-memory pipe
* ``adb``           :class:`~spare.phones.adb.AdbPhone`, a real phone over adb and the agent app
* ``adbtool``       async ``adb`` subprocess wrapper bound to one serial
* ``uitree``        ``uiautomator dump`` parsing into ``UiElement`` lists with ``@eN`` refs
* ``imaging``       screen capture to JPEG helpers shared with the simulated screen
"""
