import ipaddress
"""Student task: complete the two bounded injection defenses. Sandbox only."""


def authenticate(connection, username: str, password: str):
    """Return the matching (id, username) row or None.

    Bind the two values as SQLite parameters. Do not format input into SQL.
    The supplied connection has a users(id, username, password) table.
    """
    query = "SELECT id, username FROM users WHERE username = ? AND password = ?"
    return connection.execute(query, (username, password)).fetchone()

def ping_argv(host: str) -> list[str]:
    """Return ['ping', '-c', '1', host] for a single IPv4 address.

    This bounded task accepts IPv4 addresses, including 127.0.0.1, only.
    Reject command separators, extra arguments, hostnames and invalid addresses
    with ValueError. The caller always uses shell=False.
    """
    if not isinstance(host, str):
        raise ValueError("Host must be a string")

    try:
        # ipaddress.IPv4Address enforces strict dotted-decimal IPv4 formatting
        # and automatically rejects whitespace, flags, separators, hostnames, and IPv6
        addr = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {host!r}") from exc

    return ["ping", "-c", "1", str(addr)]