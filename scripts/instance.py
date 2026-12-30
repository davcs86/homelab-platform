"""The owner's instance directory and the paths inside it: PLATFORM_INSTANCE_DIR, default `instance`, relative to the repo root.
The only place they are spelled, with scripts/instance.sh (shell) and playbooks/group_vars/all/instance.yml (Ansible)."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT = "instance"  # the instance directory when PLATFORM_INSTANCE_DIR is unset or empty


def instance_dir() -> Path:
    return (ROOT / (os.environ.get("PLATFORM_INSTANCE_DIR") or DEFAULT)).resolve()


def inventory_dir(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / "inventory"


def inventory_file(inst: Path | None = None) -> Path:
    return inventory_dir(inst) / "hosts.yml"


def vars_dir(inst: Path | None = None) -> Path:
    return inventory_dir(inst) / "group_vars" / "all"


def secrets_dir(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / "secrets"


def secret_files(inst: Path | None = None) -> list[Path]:
    """The core's SOPS files: platform.sops.yaml, home.sops.yaml when the instance has one, and each node's heartbeat file
    (secrets/nodes/<site>/heartbeat.sops.yaml), which the edge loads beside them."""
    d = secrets_dir(inst)
    return [d / "platform.sops.yaml"] + [f for f in (d / "home.sops.yaml",) if f.is_file()] + sorted(d.glob("nodes/*/heartbeat.sops.yaml"))


def tenant_secret_files(inst: Path | None = None) -> dict[str, Path]:
    """Each tenant's own SOPS file by tenant name (secrets/tenants/<name>.sops.yaml)."""
    d = secrets_dir(inst) / "tenants"
    return {f.name.removesuffix(".sops.yaml"): f for f in sorted(d.glob("*.sops.yaml"))} if d.is_dir() else {}


def sops_config(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / ".sops.yaml"


def tenants_dir(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / "tenants"


def registry_file(inst: Path | None = None) -> Path:
    return tenants_dir(inst) / "registry.yml"


def policy_file(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / "policy" / "policy.hujson"


def core_versions() -> Path:
    return ROOT / "versions.yml"


def tenant_versions(inst: Path | None = None) -> Path:
    return vars_dir(inst) / "tenant-versions.yml"


def tenant_versions_doc(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / "docs" / "tenant-versions.md"


def scan_accepted(inst: Path | None = None) -> Path:
    return (inst or instance_dir()) / ".trivyignore.yaml"


def extra_vars_file() -> Path | None:
    """EDGE_EXTRA_VARS, relative to the repo root: a vars file the platform's tests layer over the inventory's."""
    name = os.environ.get("EDGE_EXTRA_VARS")
    return (ROOT / name).resolve() if name else None


def external_example() -> Path | None:
    """PLATFORM_EXTERNAL_EXAMPLE, relative to the repo root: a sibling repo's example, trusted only with its README marker."""
    name = os.environ.get("PLATFORM_EXTERNAL_EXAMPLE")
    return (ROOT / name).resolve() if name else None


def edge_vars_files(inst: Path | None = None) -> list[Path]:
    """What the edge play sees as variables: the core pins, the inventory's group `all` in name order, the test overlay, the registry."""
    return [core_versions(), *sorted(vars_dir(inst).glob("*.yml")), *filter(None, [extra_vars_file()]), registry_file(inst)]
