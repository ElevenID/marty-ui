"""Root-only cloud-init seed transition tests for a disposable guest."""
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

import pytest

if sys.platform != "linux":
    pytest.skip("VM seeding requires Linux", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import installer_candidate_vm_create as creation
import installer_candidate_vm_runtime as runtime
import installer_candidate_vm_seed as seed
from installer_candidate_vm_policy import (
    RESOLUTE_IMAGE, RESOLUTE_ROOTLESS_PACKAGES, ROOTLESS_PROFILES,
    ROOTLESS_PACKAGES, ROOTLESS_RESOLUTE_SCHEMA, rootless_seed_fields,
)
from test_installer_candidate_vm_create import root_trial as root_trial
from test_installer_candidate_vm_runtime import runtime_parent as runtime_parent
from test_installer_candidate_vm_runtime import VM_ID, UID, GID


def _transferred(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = root_trial
    monkeypatch.setattr(runtime, "_backing_readable", lambda _path: None)
    creation.create_overlay(source, registry, parent, vm_id=VM_ID, virtual_gib=20)
    runtime.transfer(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, uid=UID, gid=GID)
    return source, registry, parent


def test_seed_is_root_controlled_and_read_only_to_vm(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    receipt = seed.prepare(source, registry, parent, runtime_parent,
                           vm_id=VM_ID, ssh_port=22022)
    control = registry / f"{VM_ID}.control"
    media = runtime_parent / VM_ID / "seed.iso"
    assert receipt["phase"] == "seeded"
    assert receipt["qualified"] is False and receipt["launch_authorized"] is False
    assert receipt["packages"] == seed.PACKAGES
    assert seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID) == receipt
    assert stat.S_IMODE(control.stat().st_mode) == 0o700
    assert (media.stat().st_uid, media.stat().st_gid) == (0, GID)
    assert stat.S_IMODE(media.stat().st_mode) == 0o440
    assert b"PRIVATE KEY" not in (registry / f"{VM_ID}.seed-receipt.json").read_bytes()
    assert (control / "known_hosts").read_text().startswith("[127.0.0.1]:22022 ssh-ed25519 ")
    assert b"docker-compose-v2" in (control / "user-data").read_bytes()
    schema_check = subprocess.run(["/usr/bin/cloud-init", "schema", "--config-file",
                                   str(control / "user-data")], check=False,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    diagnostic = re.sub(r"[A-Za-z0-9+/=]{32,}", "<redacted>",
                        schema_check.stderr.decode("utf-8", "replace"))
    assert schema_check.returncode == 0, diagnostic[:1200]
    assert subprocess.run(["/usr/bin/setpriv", "--reuid=60000", "--regid=60000",
                           "--clear-groups", "/usr/bin/test", "-r", str(media)],
                          check=False).returncode == 0
    assert subprocess.run(["/usr/bin/setpriv", "--reuid=60000", "--regid=60000",
                           "--clear-groups", "/usr/bin/test", "-r",
                           str(control / "controller_ed25519")],
                          check=False).returncode != 0
    with pytest.raises(FileExistsError):
        seed.prepare(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, ssh_port=22022)


@pytest.mark.parametrize("resource_profile", sorted(ROOTLESS_PROFILES))
def test_explicit_rootless_seed_is_schema_checked_hash_bound_and_read_only(
    root_trial, runtime_parent, monkeypatch, resource_profile
):
    # Existing root CI supplies qemu-img, cloud-init and cloud-localds. This
    # creates only temporary media; no VM process or guest setup is executed.
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    receipt = seed.prepare(source, registry, parent, runtime_parent,
                           vm_id=VM_ID, ssh_port=22022, resource_profile=resource_profile)
    assert receipt["schema"] == seed.ROOTLESS_SCHEMA
    assert receipt["packages"] == ROOTLESS_PACKAGES
    assert all(receipt[key] == value for key, value in rootless_seed_fields(resource_profile).items())
    assert receipt["qualified"] is receipt["launch_authorized"] is False
    assert seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID) == receipt
    media = runtime_parent / VM_ID / "seed.iso"
    assert (media.stat().st_uid, media.stat().st_gid) == (0, GID)
    assert stat.S_IMODE(media.stat().st_mode) == 0o440
    control = registry / f"{VM_ID}.control"
    assert len((control / "user-data").read_bytes()) < 65536
    assert b"PRIVATE KEY" not in (registry / f"{VM_ID}.seed-receipt.json").read_bytes()


@pytest.mark.parametrize("root_trial", [RESOLUTE_IMAGE], indirect=True)
def test_resolute_source_requires_explicit_rootless_seed(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = root_trial
    monkeypatch.setattr(runtime, "_backing_readable", lambda _path: None)
    creation.create_overlay(source, registry, parent, vm_id=VM_ID, virtual_gib=20,
                            image_name=RESOLUTE_IMAGE)
    runtime.transfer(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, uid=UID, gid=GID)
    with pytest.raises(ValueError, match="Ubuntu 26.04 requires the rootless profile"):
        seed.prepare(source, registry, parent, runtime_parent, vm_id=VM_ID, ssh_port=22022)
    assert not (registry / f"{VM_ID}.seed-intent.json").exists()
    receipt = seed.prepare(source, registry, parent, runtime_parent, vm_id=VM_ID,
                           ssh_port=22022, resource_profile=sorted(ROOTLESS_PROFILES)[0])
    assert receipt["schema"] == ROOTLESS_RESOLUTE_SCHEMA
    assert receipt["packages"] == RESOLUTE_ROOTLESS_PACKAGES
    assert receipt["qualified"] is receipt["launch_authorized"] is False
    assert seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID) == receipt


def test_seed_failure_retains_intent_and_no_receipt(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    actual_command = seed.command

    def refuse_localds(argv, **kwargs):
        if argv and argv[0] == str(seed.LOCALDS):
            raise OSError("injected cloud-localds failure")
        return actual_command(argv, **kwargs)

    monkeypatch.setattr(seed, "command", refuse_localds)
    with pytest.raises(OSError, match="injected cloud-localds failure"):
        seed.prepare(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, ssh_port=22022)
    assert (registry / f"{VM_ID}.seed-intent.json").is_file()
    assert not (registry / f"{VM_ID}.seed-receipt.json").exists()
    assert (registry / f"{VM_ID}.control" / "user-data").is_file()


def test_schema_rejection_retains_intent_without_media(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    actual_command = seed.command

    def refuse_schema(argv, **kwargs):
        if argv and argv[0] == str(seed.CLOUD_INIT):
            raise ValueError("injected cloud-init schema rejection")
        return actual_command(argv, **kwargs)

    monkeypatch.setattr(seed, "command", refuse_schema)
    with pytest.raises(ValueError, match="schema rejection"):
        seed.prepare(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, ssh_port=22022)
    assert (registry / f"{VM_ID}.seed-intent.json").is_file()
    assert not (registry / f"{VM_ID}.seed-receipt.json").exists()
    assert not (runtime_parent / VM_ID / "seed.iso").exists()


def test_seed_verifier_refuses_runtime_media_replacement(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    seed.prepare(source, registry, parent, runtime_parent, vm_id=VM_ID, ssh_port=22022)
    media = runtime_parent / VM_ID / "seed.iso"
    original = media.read_bytes()
    media.rename(media.with_name("displaced-seed.iso"))
    media.write_bytes(original)
    os.chown(media, 0, GID)
    media.chmod(0o440)
    with pytest.raises(ValueError, match="seed identity differs"):
        seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID)


def test_seed_verifier_refuses_control_key_replacement(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    seed.prepare(source, registry, parent, runtime_parent, vm_id=VM_ID, ssh_port=22022)
    key = registry / f"{VM_ID}.control" / "controller_ed25519"
    replacement = key.with_name("replacement")
    shutil.copyfile(key, replacement)
    os.chmod(replacement, 0o640)
    key.unlink()
    replacement.rename(key)
    with pytest.raises(ValueError, match="permissions differ"):
        seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID)


def test_seed_verifier_refuses_runtime_directory_swap_after_transfer_check(
        root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    seed.prepare(source, registry, parent, runtime_parent, vm_id=VM_ID, ssh_port=22022)
    actual_verify = seed.verify_transfer

    def swap_after_transfer(*args, **kwargs):
        receipt = actual_verify(*args, **kwargs)
        directory = runtime_parent / VM_ID
        displaced = runtime_parent / (VM_ID + ".displaced")
        directory.rename(displaced)
        shutil.copytree(displaced, directory)
        os.chown(directory, UID, GID)
        directory.chmod(0o700)
        return receipt

    monkeypatch.setattr(seed, "verify_transfer", swap_after_transfer)
    with pytest.raises(ValueError, match="runtime directory differs"):
        seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID)


def test_seed_verifier_refuses_media_swap_during_read(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    receipt = seed.prepare(source, registry, parent, runtime_parent,
                           vm_id=VM_ID, ssh_port=22022)
    media = runtime_parent / VM_ID / "seed.iso"
    actual_read = os.read
    swapped = False

    def swap_on_media_read(fd, count):
        nonlocal swapped
        raw = actual_read(fd, count)
        if not swapped and os.fstat(fd).st_ino == receipt["seed_inode"]:
            swapped = True
            displaced = media.with_name("displaced-seed.iso")
            media.rename(displaced)
            shutil.copyfile(displaced, media)
            os.chown(media, 0, GID)
            media.chmod(0o440)
        return raw

    monkeypatch.setattr(seed.os, "read", swap_on_media_read)
    with pytest.raises(ValueError, match="seed changed during verification"):
        seed.verify_seed(source, registry, parent, runtime_parent, vm_id=VM_ID)
    assert swapped


def test_seed_replacement_during_handoff_never_completes(root_trial, runtime_parent,
                                                         monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    actual_chown = seed.os.fchown
    replaced = False

    def replace_after_chown(fd, uid, gid):
        nonlocal replaced
        actual_chown(fd, uid, gid)
        if stat.S_ISREG(os.fstat(fd).st_mode) and not replaced:
            media = runtime_parent / VM_ID / "seed.iso"
            prior = media.with_name("prior-seed.iso")
            media.rename(prior)
            shutil.copyfile(prior, media)
            os.chown(media, 0, GID)
            media.chmod(0o440)
            replaced = True

    monkeypatch.setattr(seed.os, "fchown", replace_after_chown)
    with pytest.raises(ValueError, match="media changed"):
        seed.prepare(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, ssh_port=22022)
    assert replaced
    assert (registry / f"{VM_ID}.seed-intent.json").is_file()
    assert not (registry / f"{VM_ID}.seed-receipt.json").exists()


def test_seed_byte_mutation_never_completes(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    actual_chmod = seed.os.fchmod

    def mutate_media(fd, mode):
        actual_chmod(fd, mode)
        if mode == 0o440:
            os.pwrite(fd, b"X", 0)

    monkeypatch.setattr(seed.os, "fchmod", mutate_media)
    with pytest.raises(ValueError, match="media bytes differ"):
        seed.prepare(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, ssh_port=22022)
    assert (registry / f"{VM_ID}.seed-intent.json").is_file()
    assert not (registry / f"{VM_ID}.seed-receipt.json").exists()


def test_key_flush_failure_retains_intent(root_trial, runtime_parent, monkeypatch):
    source, registry, parent = _transferred(root_trial, runtime_parent, monkeypatch)
    actual_fsync = seed.os.fsync

    def refuse_key_flush(fd):
        if os.readlink(f"/proc/self/fd/{fd}").endswith("/controller_ed25519"):
            raise OSError("injected key flush failure")
        return actual_fsync(fd)

    monkeypatch.setattr(seed.os, "fsync", refuse_key_flush)
    with pytest.raises(OSError, match="injected key flush failure"):
        seed.prepare(source, registry, parent, runtime_parent,
                     vm_id=VM_ID, ssh_port=22022)
    assert (registry / f"{VM_ID}.seed-intent.json").is_file()
    assert not (registry / f"{VM_ID}.seed-receipt.json").exists()
