class InputValidationError(ValueError):
    def __init__(self, message: str, field: str, code: str = "invalid_input") -> None:
        super().__init__(message)
        self.field = field
        self.code = code


class ModelUnavailableError(RuntimeError):
    """Raised when a required trained model artifact is missing or incompatible."""


class DatabaseUnavailableError(RuntimeError):
    """Raised when the configured database operation cannot be completed."""


class UserAlreadyExistsError(RuntimeError):
    """Raised when registration uses an email address already in the database."""
