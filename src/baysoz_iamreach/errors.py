"""Error hierarchy for baysoz-iamreach — Baysöz Labs <baysozlabs@proton.me>."""


class IamReachError(Exception):
    """Base class for all first-party errors."""


class InputError(IamReachError):
    """Raised when the scan document is malformed or unusable."""


class PolicyError(InputError):
    """Raised when an IAM policy document violates the expected schema."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        self.message = message
        super().__init__(f"{path}: {message}")
