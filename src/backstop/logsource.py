"""Which events does a rule ask about?

A Sigma rule names its log source, for example `product: windows` and `category: process_creation`. A log that Windows
wrote holds events of many kinds, and the same field can mean something else in each of them. So a rule is only asked
about events of its own kind. The lists follow the mapping that SigmaHQ tests its own rules with (tests/thor.yml), and
tools/referee.py compares the two.
"""

from typing import Any

from sigma.rule import SigmaLogSource

from backstop.errors import DataLoadError

SYSMON = "microsoft-windows-sysmon/operational"  # Windows does not tell capital letters from small ones in these names
POWERSHELL = ("microsoft-windows-powershell/operational", "powershellcore/operational")

# category -> the numbers of its events in the log of Sysmon
SYSMON_EVENTS = {
    "process_creation": {1},
    "file_change": {2},
    "network_connection": {3},
    "sysmon_status": {4, 16},
    "process_termination": {5},
    "driver_load": {6},
    "image_load": {7},
    "create_remote_thread": {8},
    "raw_access_thread": {9},
    "process_access": {10},
    "file_event": {11},
    "registry_add": {12},
    "registry_delete": {12},
    "registry_set": {13},
    "registry_rename": {14},
    "registry_event": {12, 13, 14},
    "create_stream_hash": {15},
    "pipe_created": {17, 18},
    "wmi_event": {19, 20, 21},
    "dns_query": {22},
    "file_delete": {23},
    "clipboard_change": {24},
    "process_tampering": {25},
    "file_delete_detected": {26},
    "file_block_executable": {27},
    "file_block_shredding": {28},
    "file_executable_detected": {29},
    "sysmon_error": {255},
}

# category -> its events, each as (channel, number)
CATEGORIES = {name: {(SYSMON, number) for number in numbers} for name, numbers in SYSMON_EVENTS.items()}
CATEGORIES["process_creation"].add(("security", 4688))
CATEGORIES["ps_module"] = {(channel, 4103) for channel in POWERSHELL}
CATEGORIES["ps_script"] = {(channel, 4104) for channel in POWERSHELL}
CATEGORIES["ps_classic_start"] = {("windows powershell", 400)}
CATEGORIES["ps_classic_provider_start"] = {("windows powershell", 600)}
CATEGORIES["ps_classic_script"] = {("windows powershell", 800)}

# Sysmon has one number for a registry key that was made and for one that was deleted. Its field EventType tells them
# apart. category -> the types that speak against it. Any other type says nothing: some collectors write INFO in there
OTHER_TYPES = {"registry_add": {"deletekey", "deletevalue"}, "registry_delete": {"createkey"}}

# service -> the channels in which it writes
SERVICES = {
    "application": {"application"},
    "application-experience": {
        "microsoft-windows-application-experience/program-compatibility-assistant",
        "microsoft-windows-application-experience/program-telemetry",
    },
    "applocker": {
        "microsoft-windows-applocker/exe and dll",
        "microsoft-windows-applocker/msi and script",
        "microsoft-windows-applocker/packaged app-deployment",
        "microsoft-windows-applocker/packaged app-execution",
    },
    "appmodel-runtime": {"microsoft-windows-appmodel-runtime/admin"},
    "appxdeployment-server": {"microsoft-windows-appxdeploymentserver/operational"},
    "appxpackaging-om": {"microsoft-windows-appxpackaging/operational"},
    "bitlocker": {"microsoft-windows-bitlocker/bitlocker management"},
    "bits-client": {"microsoft-windows-bits-client/operational"},
    "capi2": {"microsoft-windows-capi2/operational"},
    "certificateservicesclient-lifecycle-system": {
        "microsoft-windows-certificateservicesclient-lifecycle-system/operational",
    },
    "codeintegrity-operational": {"microsoft-windows-codeintegrity/operational"},
    "dhcp": {"microsoft-windows-dhcp-server/operational"},
    "diagnosis-scripted": {"microsoft-windows-diagnosis-scripted/operational"},
    "dns-client": {"microsoft-windows-dns client events/operational"},
    "firewall-as": {"microsoft-windows-windows firewall with advanced security/firewall"},
    "iis-configuration": {"microsoft-iis-configuration/operational"},
    "kernel-shimengine": {
        "microsoft-windows-kernel-shimengine/diagnostic",
        "microsoft-windows-kernel-shimengine/operational",
    },
    "ldap": {"microsoft-windows-ldap-client/debug"},
    "lsa-server": {"microsoft-windows-lsa/operational"},
    "msexchange-management": {"msexchange management"},
    "ntfs": {"microsoft-windows-ntfs/operational"},
    "ntlm": {"microsoft-windows-ntlm/operational"},
    "openssh": {"openssh/operational"},
    "powershell": set(POWERSHELL),
    "powershell-classic": {"windows powershell"},
    "printservice-admin": {"microsoft-windows-printservice/admin"},
    "printservice-operational": {"microsoft-windows-printservice/operational"},
    "security": {"security"},
    "security-mitigations": {
        "microsoft-windows-security-mitigations/kernel mode",
        "microsoft-windows-security-mitigations/user mode",
    },
    "sense": {"microsoft-windows-sense/operational"},
    "servicebus-client": {"microsoft-servicebus-client/admin", "microsoft-servicebus-client/operational"},
    "shell-core": {"microsoft-windows-shell-core/operational"},
    "smbclient-connectivity": {"microsoft-windows-smbclient/connectivity"},
    "smbclient-security": {"microsoft-windows-smbclient/security"},
    "smbserver-connectivity": {"microsoft-windows-smbserver/connectivity"},
    "sysmon": {SYSMON},
    "system": {"system"},
    "taskscheduler": {"microsoft-windows-taskscheduler/operational"},
    "terminalservices-localsessionmanager": {"microsoft-windows-terminalservices-localsessionmanager/operational"},
    "vhdmp": {"microsoft-windows-vhdmp/operational"},
    "windefend": {"microsoft-windows-windows defender/operational"},
    "wmi": {"microsoft-windows-wmi-activity/operational"},
}


def belongs(source: SigmaLogSource, event: dict[str, Any]) -> bool:
    """Is this event one of those that the log source of a rule names?

    True as well when nobody can tell: no list for this log source, or an event that does not say what it is."""
    if source.product not in (None, "windows"):
        return True
    kinds, channels = CATEGORIES.get(source.category or ""), SERVICES.get(source.service or "")
    if (kinds is None and channels is None) or event.get("EventID") is None:
        return True
    number, channel = event["EventID"], event.get("Channel")
    if type(number) is str and number.isdecimal():
        number = int(number)  # "1" and "01": the number that the text stands for
    if type(number) is not int or not isinstance(channel, str | None):
        raise DataLoadError(
            "an event says what it is with an EventID that is a whole number, and a Channel that is text. "
            f"Found EventID {event['EventID']!r:.60} and Channel {channel!r:.60}"
        )
    if str(event.get("EventType")).lower() in OTHER_TYPES.get(source.category or "", ()):
        return False
    if channel is None:  # a log that kept the number and dropped the channel
        return kinds is None or number in {known for _, known in kinds}
    here = channel.lower()
    return (kinds is None or (here, number) in kinds) and (channels is None or here in channels)
