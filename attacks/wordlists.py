"""Word lists for the brute-force attack. Made on the spot, the same every time.

    users.txt           10 user names, including the real one (labuser)
    passwords.txt       2000 passwords; the real one (labpass) is NOT among them
    passwords_hit.txt   the same, with the real password at line 300, so the
                        attack finds it and stops (a successful brute force)
"""
from itertools import islice, product
from pathlib import Path
from typing import NamedTuple

from lab.config import CREDENTIALS

from .files import chown_to_sudo_user, make_dirs

DEFAULT_DIR = Path(__file__).resolve().parent.parent / "data" / "wordlists"   # absolute: tools run elsewhere
HIT_LINE = 300   # 1-based line of the real password in passwords_hit.txt

USERS = ["admin", "root", "user", "test", "guest", "oracle", "postgres", "ubuntu", CREDENTIALS[0], "pi"]
BASES = ["password", "admin", "letmein", "qwerty", "welcome", "monkey", "dragon", "master", "login",
         "princess", "sunshine", "football", "baseball", "shadow", "superman", "michael", "ashley",
         "bailey", "passw0rd", "iloveyou", "trustno1", "hello", "freedom", "whatever", "starwars",
         "charlie", "donald", "summer", "winter", "secret", "computer", "internet", "server",
         "network", "service", "guest", "root", "test", "user", "default"]
SUFFIXES = ["", "1", "2", "3", "12", "123", "1234", "12345", "123456", "!", "!!", "@123", "#1", "01",
            "007", "99", "2019", "2020", "2021", "2022", "2023", "2024", "2025", "abc", "qwe", "_1",
            "321", "0", "00", "11", "22", "69", "77", "88", "000", "111", "666", "786", "pk", "!1",
            "@1", "#123", "$1", "12!", "1!", "a", "x", "q", "pass", "1q2w"]


class Wordlists(NamedTuple):
    users: Path
    passwords: Path
    passwords_hit: Path


def paths(directory=DEFAULT_DIR):
    """Where the lists are (or will be). Touches no files."""
    directory = Path(directory)
    return Wordlists(directory / "users.txt", directory / "passwords.txt", directory / "passwords_hit.txt")


def _passwords():
    candidates = dict.fromkeys(base + suffix for base, suffix in product(BASES, SUFFIXES))
    candidates.pop(CREDENTIALS[1], None)
    return list(islice(candidates, 2000))


def ensure(directory=DEFAULT_DIR):
    """Write the lists if they are not there yet. Returns their paths."""
    where = paths(directory)
    plain = _passwords()
    hit = plain[:HIT_LINE - 1] + [CREDENTIALS[1]] + plain[HIT_LINE - 1:]
    make_dirs(Path(directory))
    for path, lines in ((where.users, USERS), (where.passwords, plain), (where.passwords_hit, hit)):
        text = "\n".join(lines) + "\n"
        if not path.exists() or path.read_text() != text:
            path.write_text(text)
            chown_to_sudo_user(path)
    return where
