"""The errors that Backstop raises on purpose. Each of them means "no answer", and ends the program with exit code 2."""


class BackstopError(Exception):
    """Base class for every error Backstop raises on purpose."""


class RuleLoadError(BackstopError):
    """A rule file could not be loaded."""


class UnsupportedRuleError(BackstopError):
    """The rule is valid Sigma, and uses something that this engine does not support."""


class DataLoadError(BackstopError):
    """A log, or another data file, could not be loaded."""
