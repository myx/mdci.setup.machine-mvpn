"""The two refusals of a request. They stand apart from the token check, which reads the portal keys:
the account store raises them on a node that holds none.
"""


class AuthFailed(Exception):
    pass


class AuthRequired(Exception):
    pass
