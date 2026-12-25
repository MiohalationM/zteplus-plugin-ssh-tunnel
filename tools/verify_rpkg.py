#!/usr/bin/env python3
"""Read-only, offline RPKG v1 verifier (zero pip dependencies). Never extracts or executes."""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import gzip
import hashlib
import io
import ipaddress
import json
import lzma
import os
from pathlib import Path
import posixpath
import re
import stat
import struct
import sys
import tarfile

if __package__:
    from . import ed25519_pure
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ed25519_pure

MAX_PACKAGE = 32 << 20
MAX_EXPANDED = 64 << 20
MAX_FILES = 2048
ALLOC_BLOCK_SIZE = 4096
MAX_MANIFEST = 64 << 10
MAX_SCHEMA = 128 << 10
MAX_ICON = 64 << 10
ICON_EXTS = (".png", ".webp", ".jpg", ".jpeg", ".svg")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
VERSION_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.+-]{0,63}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
REPO_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,38}/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$")
CAP_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,31}$")
DUR_PART_RE = re.compile(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)")
LAN_PORT_RE = re.compile(r"^([1-9][0-9]{0,4})/(tcp|udp)$")
HOST_API_SCOPES = frozenset({"notify", "devices:read", "network:read", "events:sub", "summary:write", "plugins:read"})
STORAGE_MODES = frozenset({"", "any", "usb_preferred", "usb_required"})
ARCH_MAP = {
    "arm64": "arm64",
    "aarch64": "arm64",
    "linux-arm64": "arm64",
    "armv5": "armv5",
    "arm5": "armv5",
    "arm": "armv5",
    "linux-armv5-soft": "armv5",
    "any": "any",
    "all": "any",
    "noarch": "any",
}


def _read(path: Path, limit: int) -> bytes:
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
        raise ValueError("invalid input file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        current = os.fstat(stream.fileno())
        if not os.path.samestat(before, current) or current.st_size != before.st_size:
            raise ValueError("input changed")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if after.st_size != current.st_size or after.st_mtime_ns != current.st_mtime_ns:
            raise ValueError("input changed")
    if len(data) != before.st_size:
        raise ValueError("input changed")
    return data


def _safe_rel(name: str) -> str:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        raise ValueError(f"invalid archive path: {name!r}")
    clean = posixpath.normpath(name)
    if clean in (".", "..") or clean.startswith("../") or clean.startswith("/"):
        raise ValueError(f"escaping archive path: {name!r}")
    return clean


def _open_tar_bytes(data: bytes) -> bytes:
    if len(data) >= 2 and data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            out = gz.read(MAX_EXPANDED + 1)
        if len(out) > MAX_EXPANDED:
            raise ValueError("archive expanded size exceeds limit")
        return out
    if len(data) >= 6 and data[:6] == b"\xfd7zXZ\x00":
        dec = lzma.LZMADecompressor()
        out = dec.decompress(data, max_length=MAX_EXPANDED + 1)
        if len(out) > MAX_EXPANDED or not dec.eof:
            raise ValueError("xz archive expanded size exceeds limit")
        return out
    return data


def _check_entry_elf(raw: bytes, arch: str) -> None:
    if raw.startswith(b"#!"):
        return
    if len(raw) < 20 or raw[:4] != b"\x7fELF":
        if arch == "any":
            return
        raise ValueError("entry is neither an ELF binary nor a #! script")
    ei_class = raw[4]
    e_machine = struct.unpack_from("<H", raw, 18)[0]
    if arch == "arm64" and (ei_class != 2 or e_machine != 183):
        raise ValueError("entry ELF arch mismatch (want arm64)")
    if arch == "armv5" and (ei_class != 1 or e_machine != 40):
        raise ValueError("entry ELF arch mismatch (want armv5)")


def _validate_cron_field(field: str, min_val: int, max_val: int) -> None:
    field = field.strip()
    if not field:
        raise ValueError("empty cron field")
    for part in field.split(","):
        part = part.strip()
        if not part:
            raise ValueError("empty cron list item")
        range_part = part
        if "/" in part:
            range_part, step_str = part.split("/", 1)
            if not step_str.isdigit():
                raise ValueError("invalid cron step")
            step = int(step_str)
            if step <= 0 or step > max_val - min_val + 1:
                raise ValueError("cron step out of range")
        if range_part == "*":
            continue
        if "-" in range_part:
            a_str, b_str = range_part.split("-", 1)
            if not (a_str.isdigit() and b_str.isdigit()):
                raise ValueError("invalid cron range")
            a, b = int(a_str), int(b_str)
            if a < min_val or b > max_val or a > b:
                raise ValueError("cron range out of bounds")
        else:
            if not range_part.isdigit():
                raise ValueError("invalid cron value")
            v = int(range_part)
            if v < min_val or v > max_val:
                raise ValueError("cron value out of bounds")


def _align_up(size: int, block: int = ALLOC_BLOCK_SIZE) -> int:
    if size <= 0 or block <= 1:
        return size
    return ((size + block - 1) // block) * block


def _require_bool(obj: dict, key: str, ctx: str) -> bool:
    if key not in obj:
        return False
    val = obj[key]
    if type(val) is not bool:
        raise ValueError(f"invalid boolean {ctx}")
    return val


def _require_port(obj: dict, key: str, ctx: str, *, forbid_9099: bool = False) -> int:
    if key not in obj:
        return 0
    val = obj[key]
    if type(val) is not int:
        raise ValueError(f"invalid {ctx}")
    if val != 0 and (not 1024 <= val <= 65535 or (forbid_9099 and val == 9099)):
        raise ValueError(f"invalid {ctx}")
    return val


def _validate_schedule(expr: str) -> None:
    raw = expr.strip()
    if not raw:
        raise ValueError("empty schedule")
    if raw.lower().startswith("@every "):
        dur = raw[len("@every "):].strip()
        if not dur:
            raise ValueError("invalid @every duration")
        if dur[0] == "-":
            raise ValueError("@every duration must be positive")
        if dur[0] == "+":
            dur = dur[1:]
        if not dur or dur == "0":
            raise ValueError("@every duration out of range")
        pos = 0
        total_ns = Decimal(0)
        unit_ns = {
            "ns": Decimal(1),
            "us": Decimal(1_000),
            "µs": Decimal(1_000),
            "μs": Decimal(1_000),
            "ms": Decimal(1_000_000),
            "s": Decimal(1_000_000_000),
            "m": Decimal(60_000_000_000),
            "h": Decimal(3_600_000_000_000),
        }
        for m in DUR_PART_RE.finditer(dur):
            if m.start() != pos:
                raise ValueError("invalid @every duration")
            try:
                total_ns += Decimal(m.group(1)) * unit_ns[m.group(2)]
            except InvalidOperation as exc:
                raise ValueError("invalid @every duration") from exc
            pos = m.end()
        if pos == 0 or pos != len(dur):
            raise ValueError("invalid @every duration")
        if total_ns > (1 << 63) - 1:
            raise ValueError("@every duration overflow")
        if total_ns < 30_000_000_000 or total_ns > 7 * 24 * 3600 * 1_000_000_000:
            raise ValueError("@every duration out of range")
        return
    fields = raw.split()
    if len(fields) != 5:
        raise ValueError("schedule must be @every or 5-field cron")
    _validate_cron_field(fields[0], 0, 59)
    _validate_cron_field(fields[1], 0, 23)
    _validate_cron_field(fields[2], 1, 31)
    _validate_cron_field(fields[3], 1, 12)
    _validate_cron_field(fields[4], 0, 7)


def _validate_manifest(manifest: dict) -> dict:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    fmt = manifest.get("format", 1)
    if type(fmt) is not int or fmt != 1:
        raise ValueError("unsupported format version")
    pid = str(manifest.get("id", "")).strip()
    if not ID_RE.fullmatch(pid):
        raise ValueError("invalid plugin id")
    name = str(manifest.get("name", "")).strip()
    if not name or len(name) > 64:
        raise ValueError("invalid plugin name")
    ver = str(manifest.get("version", "")).strip()
    if not VERSION_RE.fullmatch(ver):
        raise ValueError("invalid version")
    rev = manifest.get("revision", 1)
    if not isinstance(rev, int) or isinstance(rev, bool) or rev < 1:
        rev = 1
    min_host = str(manifest.get("min_host_version") or "").strip().lstrip("v")
    if min_host and not SEMVER_RE.fullmatch(min_host):
        raise ValueError("invalid min_host_version")
    arch = ARCH_MAP.get(str(manifest.get("arch", "")).strip().lower())
    if arch not in ("arm64", "armv5", "any"):
        raise ValueError("unsupported arch")
    kind = str(manifest.get("kind") or "service").strip()
    if kind not in ("service", "task", "page", "runtime"):
        raise ValueError("unsupported kind")
    privileged = _require_bool(manifest, "privileged", "privileged")
    entry = str(manifest.get("entry") or "").strip()
    web_ui = manifest.get("web_ui")
    ui_port = 0
    ui_auto_port = False
    ui_unix_sock = False
    ui_static_dir = ""
    if web_ui is not None:
        if not isinstance(web_ui, dict):
            raise ValueError("invalid web_ui")
        ui_port = _require_port(web_ui, "port", "web_ui.port", forbid_9099=True)
        ui_auto_port = _require_bool(web_ui, "auto_port", "web_ui.auto_port")
        ui_unix_sock = _require_bool(web_ui, "unix_socket", "web_ui.unix_socket")
        if ui_port != 0 and (ui_auto_port or ui_unix_sock):
            raise ValueError("web_ui.port cannot be combined with auto_port or unix_socket")
        if ui_auto_port and ui_unix_sock:
            raise ValueError("web_ui.auto_port and unix_socket are mutually exclusive")
        raw_static = web_ui.get("static_dir", "")
        if raw_static is not None and not isinstance(raw_static, str):
            raise ValueError("invalid web_ui.static_dir")
        ui_static_dir = (raw_static or "").strip()
        if ui_static_dir:
            ui_static_dir = _safe_rel(ui_static_dir)
    actions = manifest.get("actions")
    if actions is not None and not isinstance(actions, list):
        raise ValueError("invalid actions")
    if kind == "page":
        if entry:
            raise ValueError("page plugin cannot set entry")
        if actions:
            raise ValueError("page plugin cannot declare actions")
        if not isinstance(web_ui, dict) or not ui_static_dir:
            raise ValueError("page plugin requires web_ui.static_dir")
        if ui_port != 0 or ui_auto_port or ui_unix_sock:
            raise ValueError("page plugin only supports static_dir (cannot set port, auto_port, or unix_socket)")
    elif kind == "runtime":
        if privileged:
            raise ValueError("runtime package cannot set privileged=true")
        if manifest.get("network") is not None:
            raise ValueError("runtime package cannot declare network hooks")
        if manifest.get("requires_pkg") is not None:
            raise ValueError("runtime package cannot declare requires_pkg")
        if web_ui is not None:
            raise ValueError("runtime package cannot declare web_ui")
        if entry:
            entry = _safe_rel(entry)
    else:
        entry = _safe_rel(entry)
    entry_mode = str(manifest.get("entry_mode") or "").strip().lower()
    if entry_mode not in ("", "extract", "xz_runtime"):
        raise ValueError("unsupported entry_mode")
    if entry_mode == "xz_runtime" and not entry:
        raise ValueError("entry_mode=xz_runtime requires entry")
    reload_hook = str(manifest.get("reload") or "").strip()
    if reload_hook:
        if reload_hook.lower() == "sighup":
            reload_hook = "sighup"
        else:
            reload_hook = _safe_rel(reload_hook)
    schedule = str(manifest.get("schedule") or "").strip()
    if schedule:
        if kind != "task":
            raise ValueError("schedule is only allowed for kind=task")
        _validate_schedule(schedule)
    req_pkg = manifest.get("requires_pkg")
    if req_pkg is not None:
        if not isinstance(req_pkg, dict):
            raise ValueError("invalid requires_pkg")
        dep_id = str(req_pkg.get("id") or "").strip()
        if not ID_RE.fullmatch(dep_id) or dep_id == pid:
            raise ValueError("invalid requires_pkg.id")
        dep_ver = str(req_pkg.get("min_version") or "").strip()
        if dep_ver and not VERSION_RE.fullmatch(dep_ver):
            raise ValueError("invalid requires_pkg.min_version")
        dep_repo = str(req_pkg.get("repo") or "").strip()
        if dep_repo and not REPO_RE.fullmatch(dep_repo):
            raise ValueError("invalid requires_pkg.repo")
        _require_bool(req_pkg, "optional", "requires_pkg.optional")
    reqs = manifest.get("requires")
    if reqs is not None:
        if not isinstance(reqs, dict):
            raise ValueError("invalid requires")
        min_ram = reqs.get("min_ram_mb", 0)
        if not isinstance(min_ram, int) or isinstance(min_ram, bool) or not 0 <= min_ram <= 4096:
            raise ValueError("invalid requires.min_ram_mb")
        storage = str(reqs.get("storage") or "").strip().lower()
        if storage not in STORAGE_MODES:
            raise ValueError("invalid requires.storage")
        caps = reqs.get("capabilities") or []
        if not isinstance(caps, list) or len(caps) > 16:
            raise ValueError("invalid requires.capabilities")
        for cap in caps:
            if not isinstance(cap, str) or not CAP_RE.fullmatch(cap.strip().lower()):
                raise ValueError("invalid requires.capabilities entry")
    host_api = manifest.get("host_api")
    if host_api is not None:
        if not isinstance(host_api, list):
            raise ValueError("invalid host_api")
        for sc in host_api:
            if not isinstance(sc, str) or sc.strip().lower() not in HOST_API_SCOPES:
                raise ValueError("invalid host_api scope")
    icon = str(manifest.get("icon") or "").strip()
    if icon:
        icon = _safe_rel(icon)
        if not icon.lower().endswith(ICON_EXTS):
            raise ValueError("unsupported icon extension")
    mem = manifest.get("memory_mb", 0)
    if not isinstance(mem, int) or isinstance(mem, bool) or not 0 <= mem <= 512:
        raise ValueError("invalid memory_mb")
    cpu_aff = manifest.get("cpu_affinity", "")
    if cpu_aff is not None:
        if not isinstance(cpu_aff, str):
            raise ValueError("invalid cpu_affinity")
        cpu_aff = cpu_aff.strip().lower()
        if cpu_aff not in ("", "auto", "non_cpu0"):
            if not cpu_aff.isdigit() or not 0 <= int(cpu_aff) <= 15 or str(int(cpu_aff)) != cpu_aff:
                raise ValueError("invalid cpu_affinity")
    hc = manifest.get("healthcheck")
    if hc is not None:
        if not isinstance(hc, dict) or kind != "service":
            raise ValueError("invalid healthcheck")
        hp = str(hc.get("http_path") or "").strip()
        if hp:
            if not hp.startswith("/") or any(ch in hp for ch in " \r\n\t"):
                raise ValueError("invalid healthcheck.http_path")
            if not isinstance(web_ui, dict) or (ui_port == 0 and not ui_auto_port and not ui_unix_sock):
                raise ValueError("healthcheck.http_path requires active web_ui")
        for field, default, lo, hi in (
            ("interval_s", 30, 10, 300),
            ("timeout_s", 3, 1, 15),
            ("retries", 3, 1, 10),
        ):
            val = hc.get(field, 0)
            if type(val) is not int:
                raise ValueError(f"invalid healthcheck.{field}")
            if val == 0:
                val = default
            if not lo <= val <= hi:
                raise ValueError(f"invalid healthcheck.{field}")
    net = manifest.get("network")
    if net is not None:
        if not isinstance(net, dict):
            raise ValueError("invalid network object")
        net_ports: dict[str, int] = {}
        net_autos: dict[str, bool] = {}
        for key, auto_key in (
            ("dns_port", "auto_dns_port"),
            ("redirect_tcp_port", "auto_redirect_tcp"),
            ("redirect_udp_port", "auto_redirect_udp"),
        ):
            port = _require_port(net, key, f"network.{key}")
            auto_flag = _require_bool(net, auto_key, f"network.{auto_key}")
            if port != 0 and auto_flag:
                raise ValueError(f"{key} and {auto_key} are mutually exclusive")
            net_ports[key] = port
            net_autos[auto_key] = auto_flag
        cidrs = net.get("redirect_cidrs")
        if cidrs is not None:
            if not isinstance(cidrs, list):
                raise ValueError("invalid redirect_cidrs")
            if len(cidrs) > 0:
                if not (
                    net_ports["redirect_tcp_port"]
                    or net_ports["redirect_udp_port"]
                    or net_autos["auto_redirect_tcp"]
                    or net_autos["auto_redirect_udp"]
                ):
                    raise ValueError("redirect_cidrs requires redirect_tcp_port or redirect_udp_port")
                if len(cidrs) > 16:
                    raise ValueError("redirect_cidrs exceeds 16 entries")
                for raw in cidrs:
                    if not isinstance(raw, str):
                        raise ValueError("invalid redirect_cidrs entry")
                    text = raw.strip()
                    addr_part, sep, mask_part = text.partition("/")
                    if not sep or not mask_part.isdigit():
                        raise ValueError(f"invalid redirect_cidrs entry {raw!r}")
                    try:
                        prefix = ipaddress.ip_network(text, strict=False)
                    except ValueError as exc:
                        raise ValueError(f"invalid redirect_cidrs entry {raw!r}") from exc
                    if prefix.prefixlen == 0:
                        raise ValueError(f"invalid redirect_cidrs entry {raw!r}")
        for spec in net.get("lan_ports") or []:
            m = LAN_PORT_RE.fullmatch(str(spec).strip().lower())
            if not m or not 1 <= int(m.group(1)) <= 65535:
                raise ValueError("invalid lan_port")
        for hook in ("net_up", "net_down"):
            val = net.get(hook)
            if val:
                if not privileged:
                    raise ValueError(f"{hook} requires privileged=true")
                _safe_rel(str(val))
    mcp = manifest.get("mcp")
    if mcp is not None:
        if not isinstance(mcp, dict):
            raise ValueError("invalid mcp")
        _require_bool(mcp, "expose_status", "mcp.expose_status")
        socket = mcp.get("socket")
        if socket is not None and not isinstance(socket, str):
            raise ValueError("invalid mcp.socket")
    return {
        "id": pid,
        "name": name,
        "version": ver,
        "revision": rev,
        "arch": arch,
        "kind": kind,
        "entry": entry,
        "entry_mode": entry_mode,
        "reload": reload_hook,
        "icon": icon,
        "publisher": str(manifest.get("publisher") or ""),
        "privileged": privileged,
    }


def verify_package(data: bytes, public: bytes | None = None) -> dict:
    if not 0 < len(data) <= MAX_PACKAGE:
        raise ValueError("invalid package size")
    if public is not None and len(public) != 32:
        raise ValueError("invalid public key length")
    tar_bytes = _open_tar_bytes(data)
    files: dict[str, bytes] = {}
    expanded = 0
    estimated_disk = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ValueError(f"unsupported archive member type: {member.name!r}")
                clean = _safe_rel(member.name)
                if clean in files:
                    raise ValueError(f"duplicate archive member: {clean!r}")
                if len(files) >= MAX_FILES:
                    raise ValueError("archive exceeds maximum file count")
                entry_disk = _align_up(member.size)
                if member.size < 0 or expanded + member.size > MAX_EXPANDED or estimated_disk + entry_disk > MAX_EXPANDED:
                    raise ValueError("expanded size exceeds limit")
                stream = tf.extractfile(member)
                if stream is None:
                    raise ValueError("cannot read member")
                payload = stream.read(member.size + 1)
                if len(payload) != member.size:
                    raise ValueError("truncated member")
                expanded += member.size
                estimated_disk += entry_disk
                files[clean] = payload
    except tarfile.TarError as exc:
        raise ValueError(f"invalid tar archive: {exc}") from exc

    manifest_raw = files.get("manifest.json")
    if not manifest_raw or len(manifest_raw) > MAX_MANIFEST:
        raise ValueError("missing or oversized manifest.json")
    manifest = json.loads(manifest_raw.decode("utf-8"))
    info = _validate_manifest(manifest)
    if "files" in manifest:
        actual = {name: hashlib.sha256(data).hexdigest() for name, data in files.items()
                  if name not in ("manifest.json", "signature.sig")}
        if manifest["files"] != actual:
            raise ValueError("package file digest mismatch")

    if "ui-schema.json" in files:
        if len(files["ui-schema.json"]) > MAX_SCHEMA:
            raise ValueError("ui-schema.json too large")
        json.loads(files["ui-schema.json"].decode("utf-8"))

    entry = info["entry"]
    if entry:
        if info["entry_mode"] == "xz_runtime":
            if entry + ".xz" not in files:
                raise ValueError("entry_mode=xz_runtime requires .xz entry")
            dec = lzma.LZMADecompressor()
            raw_entry = dec.decompress(files[entry + ".xz"], max_length=MAX_EXPANDED + 1)
            if len(raw_entry) > MAX_EXPANDED or not dec.eof:
                raise ValueError("decompressed entry exceeds limit")
            _check_entry_elf(raw_entry, info["arch"])
        elif entry in files:
            _check_entry_elf(files[entry], info["arch"])
        elif entry + ".xz" in files:
            dec = lzma.LZMADecompressor()
            raw_entry = dec.decompress(files[entry + ".xz"], max_length=MAX_EXPANDED + 1)
            if len(raw_entry) > MAX_EXPANDED or not dec.eof:
                raise ValueError("decompressed entry exceeds limit")
            _check_entry_elf(raw_entry, info["arch"])
        else:
            raise ValueError("missing declared entry")
    reload_hook = info["reload"]
    if reload_hook and reload_hook != "sighup" and reload_hook not in files:
        raise ValueError("missing declared reload script")

    icon = info["icon"]
    if icon:
        if icon not in files:
            raise ValueError("missing declared icon")
        raw_icon = files[icon]
        if not 0 < len(raw_icon) <= MAX_ICON:
            raise ValueError("icon size out of range")
        low = icon.lower()
        if low.endswith(".png") and not raw_icon.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("invalid png icon")
        if low.endswith(".webp") and not (len(raw_icon) >= 12 and raw_icon[:4] == b"RIFF" and raw_icon[8:12] == b"WEBP"):
            raise ValueError("invalid webp icon")
        if (low.endswith(".jpg") or low.endswith(".jpeg")) and not raw_icon.startswith(b"\xff\xd8\xff"):
            raise ValueError("invalid jpeg icon")
        if low.endswith(".svg"):
            if b"\x00" in raw_icon:
                raise ValueError("invalid svg icon")
            text = raw_icon.decode("utf-8").lstrip("\ufeff").strip().lower()
            if (not text.startswith("<svg") and not text.startswith("<?xml")) or "<svg" not in text:
                raise ValueError("invalid svg icon")

    sig_raw = files.get("signature.sig")
    if sig_raw is not None:
        if len(sig_raw) != 64:
            raise ValueError("invalid signature length")
        if public is not None:
            if not ed25519_pure.verify(public, b"rpkg-v1\n" + manifest_raw, sig_raw):
                raise ValueError("invalid Ed25519 signature")
            pub_hash = hashlib.sha256(public).hexdigest()
            if info["publisher"] and info["publisher"] != pub_hash:
                raise ValueError("publisher digest mismatch")
            sig_status = "verified"
            publisher = pub_hash
        else:
            sig_status = "signed_unverified"
            publisher = info["publisher"]
    else:
        if public is not None:
            raise ValueError("package is unsigned but --pub was provided")
        sig_status = "unsigned"
        publisher = ""

    return {
        "id": info["id"],
        "version": info["version"],
        "revision": info["revision"],
        "arch": info["arch"],
        "kind": info["kind"],
        "publisher": publisher,
        "signature_status": sig_status,
        "package_bytes": len(data),
        "expanded_bytes": expanded,
        "package_sha256": hashlib.sha256(data).hexdigest(),
        "files": sorted(files.keys()),
    }


def parse_public_key(raw: bytes) -> bytes:
    s = raw.strip()
    if s.startswith(b"rpkg-v1-public "):
        s = s[len(b"rpkg-v1-public "):].strip()
    if not re.fullmatch(rb"[0-9a-fA-F]{64}", s):
        raise ValueError("invalid public key")
    return bytes.fromhex(s.decode("ascii"))


def verify_files(path: Path, pub: Path | None = None, current: Path | None = None) -> dict:
    public = parse_public_key(_read(pub, 128)) if pub is not None else None
    report = verify_package(_read(path, MAX_PACKAGE), public)
    if current is not None:
        old = verify_package(_read(current, MAX_PACKAGE), public)
        if report["id"] != old["id"] or report["arch"] != old["arch"]:
            raise ValueError("incompatible package identity or arch")
        if public is not None and report["publisher"] != old["publisher"]:
            raise ValueError("publisher changed")
        if report["revision"] <= old["revision"]:
            raise ValueError("not a newer revision")
        report["previous_sha256"] = old["package_sha256"]
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--in", dest="package", type=Path, required=True, help="local .rpkg file")
    parser.add_argument("--pub", type=Path, help="optional Ed25519 publisher public key")
    parser.add_argument("--current", type=Path, help="optional current .rpkg to check upgrade compatibility")
    args = parser.parse_args()
    try:
        result = verify_files(args.package, args.pub, args.current)
    except (OSError, ValueError, TypeError, KeyError, UnicodeDecodeError, lzma.LZMAError):
        print("RPKG verification failed. Check the package, public key and upgrade compatibility.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
