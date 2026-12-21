"""Small helpers for files made while running under sudo."""
import os


def chown_to_sudo_user(path):
    """Under sudo, hand a file back to the person who ran it (not root)."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid and gid:
        os.chown(path, int(uid), int(gid))


def make_dirs(directory):
    """mkdir -p, and give every folder it had to create to the sudo user."""
    missing = [p for p in (directory, *directory.parents) if not p.exists()]
    directory.mkdir(parents=True, exist_ok=True)
    for path in missing:
        chown_to_sudo_user(path)
