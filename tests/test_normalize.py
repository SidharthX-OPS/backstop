"""Windows events in, flat events out."""

import pytest

from backstop.normalize import dig, event_id, normalize_windows, with_sysmon_names

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def windows(number, data, channel=SYSMON, provider="Microsoft-Windows-Sysmon"):
    """An event in the shape in which it lies in an .evtx file, cut down to what the tests need."""
    name = {"#attributes": {"Name": provider, "Guid": "5770385F-C22A-43E0-BF4C-06F5698FFBD9"}}
    system = {"Provider": name, "EventID": number, "Channel": channel, "Computer": "WORKSTATION"}
    return {"System": system, "EventData": data}


def top(number, channel=SYSMON, provider="Microsoft-Windows-Sysmon"):
    """What every flat Windows event starts with."""
    return {"EventID": number, "Channel": channel, "Provider_Name": provider}


@pytest.mark.parametrize(
    ("path", "found"),
    [
        ("System.Channel", SYSMON),
        ("System.Provider.#attributes.Name", "Microsoft-Windows-Sysmon"),
        ("EventData.CommandLine", None),  # the last step is missing
        ("UserData.Operation", None),  # the first step is missing
        ("EventData.Image.length", None),  # a step leads into a text, and not into a dict
    ],
)
def test_dig(path, found):
    assert dig(windows(1, {"Image": "a.exe"}), path) == found


@pytest.mark.parametrize(
    ("system", "number"),
    [({"EventID": 1}, 1), ({"EventID": {"#attributes": {"Qualifiers": 16384}, "#text": 7036}}, 7036), ({}, None)],
    ids=["a plain number", "wrapped, as older programs write it", "no number"],
)
def test_event_id(system, number):
    assert event_id(system) == number


def test_a_windows_event_becomes_flat_and_a_value_keeps_its_type():
    event = windows(1, {"Image": "C:\\Windows\\System32\\whoami.exe", "ProcessId": 7156})
    assert normalize_windows(event) == top(1) | {"Image": "C:\\Windows\\System32\\whoami.exe", "ProcessId": 7156}


def test_a_wrapped_event_id_is_unwrapped():
    assert normalize_windows(windows({"#text": 1}, {}))["EventID"] == 1


@pytest.mark.parametrize("data", [None, "", {}])
def test_an_event_without_fields_is_still_an_event(data):
    assert normalize_windows(windows(5, data)) == top(5)


def test_an_event_with_only_a_number_is_still_an_event():
    assert normalize_windows({"System": {"EventID": 104}}) == {"EventID": 104, "Channel": None, "Provider_Name": None}


def test_a_field_of_the_event_cannot_replace_what_system_says():
    assert normalize_windows(windows(1, {"EventID": 99, "Channel": "x", "Provider_Name": "y"})) == top(1)


def test_what_belongs_to_the_xml_is_not_a_field():
    assert "#attributes" not in normalize_windows(windows(1, {"#attributes": {"Name": "x"}, "Image": "a.exe"}))


def test_a_field_name_loses_its_spaces():
    flat = normalize_windows(windows(5007, {"Old Value": "", "New Value": "HKLM\\SOFTWARE\\x = 0x0"}))
    assert flat["NewValue"] == "HKLM\\SOFTWARE\\x = 0x0" and flat["OldValue"] == ""
    assert "New Value" not in flat


# ---- UserData ------------------------------------------------------------------------------------------------------
def test_fields_below_userdata_are_fields_of_the_event():
    fields = {"#attributes": {"xmlns": "http://x"}, "Operation": "Start", "Result": "0x80041003"}
    event = {"System": {"EventID": 5858, "Channel": "WMI"}, "UserData": {"Operation_ClientFailure": fields}}
    wanted = {"EventID": 5858, "Channel": "WMI", "Provider_Name": None, "Operation": "Start", "Result": "0x80041003"}
    assert normalize_windows(event) == wanted


def test_a_field_of_eventdata_wins_over_one_of_userdata_with_the_same_name():
    event = windows(1, {"Image": "a.exe"}) | {"UserData": {"Wrapper": {"Image": "b.exe", "Extra": "x"}}}
    assert normalize_windows(event) == top(1) | {"Image": "a.exe", "Extra": "x"}


@pytest.mark.parametrize("userdata", [None, "", "text", {"Wrapper": "text"}, {"Wrapper": None}])
def test_a_userdata_without_fields_adds_nothing(userdata):
    event = windows(1, {"Image": "a.exe"}) | {"UserData": userdata}
    assert normalize_windows(event) == top(1) | {"Image": "a.exe"}


# ---- the Security log ----------------------------------------------------------------------------------------------
NEW_PROCESS = {
    "SubjectUserName": "IEUser",
    "SubjectLogonId": "0x53ca2",
    "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
    "ParentProcessName": "C:\\Windows\\explorer.exe",
    "CommandLine": "",
}


def security(number, data):
    """An event of the Security log, flat, before the names of Sysmon are added."""
    channel, provider = "Security", "Microsoft-Windows-Security-Auditing"
    return normalize_windows(windows(number, data, channel=channel, provider=provider))


def test_event_4688_gets_the_names_of_sysmon_as_well():
    flat = with_sysmon_names(security(4688, NEW_PROCESS))
    assert flat["Image"] == flat["NewProcessName"] == "C:\\Windows\\System32\\cmd.exe"
    assert flat["ParentImage"] == flat["ParentProcessName"] == "C:\\Windows\\explorer.exe"
    assert flat["LogonId"] == flat["SubjectLogonId"] == "0x53ca2"
    assert flat["CommandLine"] == ""  # Windows only records command lines when a setting tells it to


def test_an_old_windows_writes_no_parent():
    old = {key: value for key, value in NEW_PROCESS.items() if key != "ParentProcessName"}
    assert "ParentImage" not in with_sysmon_names(security(4688, old))


@pytest.mark.parametrize(
    ("number", "has_image"), [(4688, True), ({"#text": 4688}, True), ("4688", True), (4624, False)]
)
def test_only_event_4688_gets_other_names(number, has_image):
    flat = with_sysmon_names(security(number, NEW_PROCESS))
    assert ("Image" in flat) is has_image and "NewProcessName" in flat


def test_a_name_that_the_event_has_already_is_not_replaced():
    assert with_sysmon_names({"EventID": 4688, "NewProcessName": "a.exe", "Image": "b.exe"})["Image"] == "b.exe"


@pytest.mark.parametrize("event", [{"EventID": 1, "Image": "a.exe"}, {"Image": "a.exe"}, {}])
def test_every_other_event_passes_through_as_it_is(event):
    assert with_sysmon_names(dict(event)) == event
