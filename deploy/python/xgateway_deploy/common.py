"""Private files and bounded subprocess calls shared by deployment tools."""
import os
import stat
import subprocess
import tempfile
from pathlib import Path


class DeploymentError(Exception):
    """An actionable message that never includes captured configuration/secrets."""


def require_root():
    if os.geteuid() != 0:
        raise DeploymentError("run this command as root (sudo)")


def command(arguments, *, timeout=30, check=True):
    try:
        result = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise DeploymentError(f"{Path(arguments[0]).name} timed out") from None
    if check and result.returncode != 0:
        raise DeploymentError(f"{Path(arguments[0]).name} failed; inspect its configuration or journal")
    return result


def private_directory(path):
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
        raise DeploymentError(f"{path} must be a real root-owned directory")
    os.chmod(path, 0o700)
    return path


def private_file(path):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise DeploymentError(f"{path} must be a regular root-owned file with mode 0600")
    if info.st_size > 1024 * 1024:
        raise DeploymentError(f"{path} exceeds the 1 MiB setup limit")
    return path


def atomic_write(path, data):
    path = Path(path)
    fd, pending = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(pending).unlink(missing_ok=True)
