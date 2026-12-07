class AitaError(Exception):
    """An error from the AI-TA server, or from sign-in. ``status`` is the HTTP
    status (0 when no request was made); ``str(e)`` is safe to show students."""

    def __init__(self, status: int, message: str, body=None):
        super().__init__(message)
        self.status = status
        self.body = body
