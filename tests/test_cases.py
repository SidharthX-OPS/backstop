"""Sixteen small rules, each with a log and the answer that Sigma asks for. They were worked out by hand."""

import pytest

from backstop.engine import rule_fires

# (detection, events, fires?)
CASES = [
    # case 1
    (r"""
        selection:
            Image|endswith: '\net.exe'
            CommandLine|contains: 'user /add'
        condition: selection
    """, [{"Image": "C:\\Windows\\System32\\net.exe", "CommandLine": "net user"}], False),
    # case 2
    (r"""
        selection:
            CommandLine|contains:
                - 'user /add'
                - 'localgroup administrators'
        condition: selection
    """, [{"CommandLine": "net localgroup administrators bob /add"}], True),
    # case 3
    (r"""
        selection:
            CommandLine|contains|all:
                - 'user /add'
                - 'localgroup administrators'
        condition: selection
    """, [{"CommandLine": "net localgroup administrators bob /add"}], False),
    # case 4
    (r"""
        selection:
            CommandLine|contains: 'whoami'
        condition: selection
    """, [{"CommandLine": "WHOAMI /ALL"}], True),
    # case 5
    (r"""
        selection:
            CommandLine|re: 'whoami'
        condition: selection
    """, [{"CommandLine": "WHOAMI /ALL"}], False),
    # case 6
    (r"""
        selection:
            Image: 'whoami.exe'
        condition: selection
    """, [{"Image": "C:\\Windows\\System32\\whoami.exe"}], False),
    # case 7
    (r"""
        selection:
            Image: '*\whoami.exe'
        condition: selection
    """, [{"Image": "C:\\Windows\\System32\\whoami.exe"}], True),
    # case 8
    (r"""
        selection:
            ParentImage|endswith: '\cmd.exe'
        condition: selection
    """, [{"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c dir"}], False),
    # case 9
    (r"""
        selection:
            Image|endswith: '\whoami.exe'
        filter:
            ParentImage|endswith: '\inventory.exe'
        condition: selection and not filter
    """, [{"Image": "C:\\Windows\\System32\\whoami.exe", "ParentImage": "C:\\Tools\\inventory.exe"}], False),
    # case 10
    (r"""
        selection:
            Image|endswith: '\whoami.exe'
        filter:
            ParentImage|endswith: '\inventory.exe'
        condition: selection and not filter
    """, [{"Image": "C:\\Windows\\System32\\whoami.exe"}], True),
    # case 11
    (r"""
        selection_img:
            Image|endswith: '\whoami.exe'
        selection_cli:
            CommandLine|contains: 'whoami'
        condition: 1 of selection_*
    """, [{"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami"}], True),
    # case 12
    (r"""
        selection_img:
            Image|endswith: '\whoami.exe'
        selection_cli:
            CommandLine|contains: 'whoami'
        condition: all of selection_*
    """, [{"Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami"}], False),
    # case 13
    (r"""
        a:
            CommandLine|contains: 'whoami'
        b:
            CommandLine|contains: 'ipconfig'
        c:
            CommandLine|contains: 'netstat'
        condition: a or b and c
    """, [{"CommandLine": "whoami"}], True),
    # case 14
    (r"""
        selection:
            EventID: 4688
        condition: selection
    """, [{"EventID": "4688"}], True),
    # case 15
    (r"""
        sel_a:
            CommandLine|contains: 'whoami'
        sel_b:
            CommandLine|contains: 'ipconfig'
        condition: sel_a and sel_b
    """, [{"CommandLine": "whoami"}, {"CommandLine": "ipconfig /all"}], False),
    # case 16
    (r"""
        selection:
            CommandLine|startswith: 'net'
        condition: selection
    """, [{"CommandLine": "netstat -an"}], True),
]


@pytest.mark.parametrize("detection, events, fires", CASES, ids=[f"case {n}" for n in range(1, len(CASES) + 1)])
def test_case(make_rule, detection, events, fires):
    assert rule_fires(make_rule(detection), events) is fires
