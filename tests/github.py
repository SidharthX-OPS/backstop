"""How the build machine of GitHub reads what a program prints. Follows the source: actions/runner, ActionCommand.cs."""

import re

ORDERS = {"error", "warning", "notice", "debug", "group", "endgroup", "echo", "add-mask", "add-matcher", "set-output"}
ORDERS |= {"remove-matcher", "save-state", "set-env", "add-path", "stop-commands", "internal-set-repo-path"}


def text(escaped):
    return escaped.replace("%0D", "\r").replace("%0A", "\n").replace("%25", "%")


def name(escaped):
    escaped = escaped.replace("%0D", "\r").replace("%0A", "\n").replace("%3A", ":").replace("%2C", ",")
    return escaped.replace("%25", "%")


def order(line):
    """The order in a line, as (word, names, text). None for a line that GitHub only shows."""
    new = re.match(r"\s*::(.*?)::(.*)", line, re.DOTALL)
    if new:
        word, _, rest = new[1].partition(" ")
        if word in ORDERS:
            pairs = [pair.split("=", 1) for pair in rest.strip().split(",") if "=" in pair]
            return word, {key: name(value) for key, value in pairs}, text(new[2])
    old = re.search(r"##\[(.*?)\](.*)", line, re.DOTALL)  # the old way to write one works at any place of a line
    if old and old[1].split(" ")[0] in ORDERS:
        return old[1].split(" ")[0], {}, old[2]
    return None


def orders(output):
    """Every order in the output of a program. After a stop, GitHub obeys nothing until the word comes back."""
    found, word = [], None
    for line in output.splitlines():
        if word:
            word = None if line.strip() == f"::{word}::" else word
            continue
        one = order(line)
        if one and one[0] == "stop-commands":
            word = one[2]
        elif one:
            found.append(one)
    return found
