"""Shared allowlists for user documentation and tar deployment helpers."""
from pathlib import Path
import shutil
import sys

DOCUMENTS = (
    "architecture.md",
    "deployment.md",
    "web-deployment.md",
    "api-v0.2.md",
    "openapi.json",
    "releases.md",
    "traffic-accounting.md",
    "fd-resource-budget.md",
)
PYTHON_MODULES = (
    "__init__.py", "common.py", "configuration.py", "host.py", "lans.py",
    "maintenance.py", "setup.py", "web.py", "yaml_config.py",
)
DEPLOY_FILES = (
    "xgateway.service", "xgateway-bpffs.service", "xgateway-setup",
    "xgateway-preflight", "xgateway-postinstall",
) + tuple(f"python/xgateway_deploy/{name}" for name in PYTHON_MODULES)


def install_file(source, destination, mode=0o644):
    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def install_documents(root, destination):
    for name in DOCUMENTS:
        install_file(root / "docs" / name, destination / name)


def install_tar_support(root, destination):
    install_documents(root, destination / "docs")
    for name in DEPLOY_FILES:
        install_file(root / "deploy" / name, destination / "deploy" / name)


if __name__ == "__main__":
    install_tar_support(Path(__file__).resolve().parent.parent, Path(sys.argv[1]))
