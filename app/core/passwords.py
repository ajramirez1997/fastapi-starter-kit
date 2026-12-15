"""Common-password check.

A local allowlist of frequently breached passwords (top entries from public
breach corpuses such as HaveIBeenPwned). Checked during registration, password
change, and password reset so users can't pick passwords that appear in
credential-stuffing lists. No external API call is needed.
"""

COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456",
        "123456789",
        "qwerty",
        "password",
        "12345678",
        "111111",
        "1234567890",
        "1234567",
        "abc123",
        "1234",
        "password1",
        "iloveyou",
        "12345",
        "123123",
        "qwertyuiop",
        "123321",
        "654321",
        "7777777",
        "121212",
        "000000",
        "qwerty123",
        "1q2w3e",
        "zxcvbnm",
        "asdfgh",
        "password123",
        "admin",
        "welcome",
        "monkey",
        "dragon",
        "master",
        "login",
        "princess",
        "foobar",
        "666666",
        "66666666",
        "passw0rd",
        "123qwe",
        "123456a",
        "superman",
        "batman",
        "trustno1",
        "sunshine",
        "shadow",
        "football",
        "baseball",
        "michael",
        "access",
        "whatever",
        "niagara",
        "justin",
        "lovely",
        "ashley",
        "soccer",
        "daniel",
        "charlie",
        "987654321",
        "fuckyou",
        "aa123456",
        "ddd123",
        "gutemberg",
        "123456789q",
        "123456789a",
        "123456789b",
        "123456789c",
        "123456789d",
        "123456789e",
        "123456789f",
        "qazwsx",
        "100200",
    }
)


def is_common_password(password: str) -> bool:
    """Return True if `password` appears in the common-password allowlist.

    Comparison is case-insensitive after stripping surrounding whitespace.
    """
    return password.strip().lower() in COMMON_PASSWORDS
