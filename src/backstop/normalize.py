"""Windows events in, flat events out.

The engine knows one shape only: a flat dict whose keys are the field names that Sigma rules use, such as Image and
CommandLine. Windows nests its events, and its Security log has names of its own. The functions here turn one into the
other. They read nothing and write nothing: a dict goes in, a dict comes out.
"""

from typing import Any

Event = dict[str, Any]

# event 4688 of the Security log, "A new process has been created": its own name -> the name that Sigma rules use
SECURITY_NAMES = {"NewProcessName": "Image", "ParentProcessName": "ParentImage", "SubjectLogonId": "LogonId"}


def dig(event: object, path: str) -> Any:
    """Follow a path such as 'Provider.#attributes.Name' into nested dicts. None as soon as a step is missing."""
    found = event
    for key in path.split("."):
        if not isinstance(found, dict):
            return None
        found = found.get(key)
    return found


def event_id(system: Event) -> Any:
    """The number of a Windows event. Older programs wrap it: {"#attributes": {...}, "#text": 7036}."""
    number = system.get("EventID")
    return number.get("#text") if isinstance(number, dict) else number


def part(event: Event, name: str) -> Event:
    """One part of a Windows event, such as System or EventData. An empty dict if the part is missing or empty."""
    found = event.get(name)
    return found if isinstance(found, dict) else {}


def normalize_windows(event: Event) -> Event:
    """A Windows event, as it lies in an .evtx file -> a flat event.

    EventID, Channel and Provider_Name come out of System. Every field of EventData is kept, under its own name without
    spaces. Some programs write UserData in place of EventData, and there the fields lie one level further down."""
    system = part(event, "System")
    flat = {
        "EventID": event_id(system),
        "Channel": system.get("Channel"),
        "Provider_Name": dig(system, "Provider.#attributes.Name"),
    }
    groups = [part(event, "EventData"), *(inner for inner in part(event, "UserData").values())]
    for fields in groups:
        if not isinstance(fields, dict):
            continue
        for field, value in fields.items():
            name = field.replace(" ", "")  # "New Value" in the log is NewValue in a rule
            if name not in flat and not name.startswith("#"):
                flat[name] = value
    return flat


def with_sysmon_names(flat: Event) -> Event:
    """A process start that the Security log tells gets the names of Sysmon as well. Any other event stays as it is.

    This is for every flat event, whoever made it flat: programs that collect logs keep the names of Windows."""
    if str(flat.get("EventID")) == "4688":  # compared as text: some tools write the number as text
        for own, sigma in SECURITY_NAMES.items():
            if own in flat:
                flat.setdefault(sigma, flat[own])
    return flat
