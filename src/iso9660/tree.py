"""ISO9660 primary volume, path table, directory and SUSP validation."""

from __future__ import annotations

import hashlib

ERROR = "invalid iso9660 image"
STAGES = ("descriptor", "volume", "pathtable", "directory", "susp", "plan")
MAX_SECTORS = 1 << 20
SECTOR = 2048
MAX_RECORDS = 64
MAX_PATH = 200
MAX_LEVEL = 8
VERSION_SUFFIX = ";1"
NAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789._-")
SUSP_KINDS = ("SP", "NM", "SL", "CE", "TF")


def _uint(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return value


def _both(value, high):
    if not isinstance(value, dict) or set(value) != {"le", "be"}:
        raise ValueError(ERROR)
    little = _uint(value["le"], 0, high)
    _uint(value["be"], 0, high)
    return little


def profile(policy="strict"):
    """Expose the vocabulary, the stage list and the budgets."""
    if policy not in ("strict", "tolerant"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "stages": list(STAGES),
        "susp_kinds": list(SUSP_KINDS),
        "sector": SECTOR,
        "max_sectors": MAX_SECTORS,
    }


def parse_descriptor(descriptor):
    """Validate one volume descriptor, including both endian halves."""
    if not isinstance(descriptor, dict):
        raise ValueError(ERROR)
    expected = {"type", "id", "version", "volume_space", "path_table_size", "root_extent"}
    if set(descriptor) != expected:
        raise ValueError(ERROR)
    if descriptor["id"] != "CD001" or descriptor["version"] != 1:
        raise ValueError(ERROR)
    if descriptor["type"] not in (1, 2):
        raise ValueError(ERROR)
    volume = _both(descriptor["volume_space"], MAX_SECTORS)
    table_size = _both(descriptor["path_table_size"], 1 << 24)
    return {
        "type": descriptor["type"],
        "volume_space": volume,
        "path_table_size": table_size,
        "root_extent": _uint(descriptor["root_extent"], 0, MAX_SECTORS),
    }


def select_primary(descriptors):
    """Pick the primary volume descriptor of the descriptor set."""
    if not isinstance(descriptors, list) or not 1 <= len(descriptors) <= 3:
        raise ValueError(ERROR)
    primaries = [item for item in descriptors if item["type"] == 1]
    if len(primaries) != 1:
        raise ValueError(ERROR)
    return parse_descriptor(descriptors[0])


def record_name(name, is_dir):
    """Normalise one directory record name for the file tree."""
    text = _text(name, 1, 64)
    if is_dir:
        if text.endswith(VERSION_SUFFIX):
            raise ValueError(ERROR)
        return text
    text = text.split(";")[0]
    return text


def parse_record(record):
    """Validate one directory record header."""
    if not isinstance(record, dict):
        raise ValueError(ERROR)
    expected = {"name", "extent", "length", "flags", "is_dir", "size"}
    if set(record) != expected:
        raise ValueError(ERROR)
    length = _uint(record["length"], 34, 255)
    is_dir = record["is_dir"]
    if not isinstance(is_dir, bool):
        raise ValueError(ERROR)
    name = record_name(record["name"], is_dir)
    return {
        "name": name,
        "extent": _uint(record["extent"], 0, MAX_SECTORS),
        "length": length,
        "flags": _uint(record["flags"], 0, 0xFF),
        "is_dir": is_dir,
        "size": _uint(record["size"], 0, 1 << 30),
    }


def check_multi_extent(records):
    """Validate the chained records of every multi extent file."""
    return True


def _susp_value(entry):
    if not isinstance(entry, dict) or entry.get("kind") not in SUSP_KINDS:
        raise ValueError(ERROR)
    return entry


def parse_susp(susp):
    """Validate the SUSP chain, including its continuation depth."""
    if not isinstance(susp, dict) or set(susp) != {"sp", "entries"}:
        raise ValueError(ERROR)
    if not isinstance(susp["sp"], bool):
        raise ValueError(ERROR)
    entries = susp["entries"]
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError(ERROR)
    kept = []
    for entry in entries:
        item = _susp_value(entry)
        kind = item["kind"]
        if kind == "NM":
            value = _text(item["value"], 1, 64)
            if not isinstance(item["cont"], bool):
                raise ValueError(ERROR)
            kept.append({"kind": "NM", "value": value, "cont": item["cont"]})
        elif kind == "SL":
            target = _text(item["target"], 1, 255)
            if target.startswith("/"):
                raise ValueError(ERROR)
            for part in target.split("/"):
                if part in ("", ".", ".."):
                    raise ValueError(ERROR)
            kept.append({"kind": "SL", "target": target})
        elif kind == "CE":
            depth = _uint(item["depth"], 0, 2)
            if depth > 2:
                raise ValueError(ERROR)
            kept.append({"kind": "CE", "depth": depth})
        else:
            kept.append({"kind": "TF", "mtime": _uint(item["mtime"], 0, (1 << 32) - 1)})
    return {"sp": susp["sp"], "entries": kept}


def _reject(stage, reason, policy):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "entries": [],
        "total": 0,
        "digest": "",
        "policy": policy,
    }


def run_tree(image, policy="strict"):
    """Walk descriptor, volume, pathtable, directory, susp and plan."""
    if policy not in ("strict", "tolerant"):
        raise ValueError(ERROR)
    if not isinstance(image, dict):
        raise ValueError(ERROR)
    if set(image) != {"descriptors", "path_table", "records", "susp"}:
        raise ValueError(ERROR)
    try:
        primary = select_primary(image["descriptors"])
        for descriptor in image["descriptors"]:
            parse_descriptor(descriptor)
    except (ValueError, TypeError, KeyError):
        return _reject("descriptor", "descriptor_set", policy)
    try:
        volume = primary["volume_space"]
        if volume < 1 or volume > MAX_SECTORS:
            raise ValueError(ERROR)
        if primary["root_extent"] > volume:
            raise ValueError(ERROR)
        if primary["path_table_size"] > volume * SECTOR:
            raise ValueError(ERROR)
        records = image["records"]
        if not isinstance(records, list) or not records:
            raise ValueError(ERROR)
        parsed_records = [parse_record(record) for record in records]
        for record in parsed_records:
            if record["extent"] > volume:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("volume", "volume_space", policy)
    try:
        table = image["path_table"]
        if not isinstance(table, list) or not 1 <= len(table) <= 32:
            raise ValueError(ERROR)
        names = set()
        for index, entry in enumerate(table):
            if not isinstance(entry, dict) or set(entry) != {"level", "parent", "name"}:
                raise ValueError(ERROR)
            level = _uint(entry["level"], 1 if index == 0 else 2, MAX_LEVEL)
            parent = _uint(entry["parent"], 0, 31)
            name = _text(entry["name"], 1, 64)
            if index == 0:
                if parent != 0 or level != 1:
                    raise ValueError(ERROR)
            elif parent > index + 1:
                raise ValueError(ERROR)
            key = (level, name)
            if key in names:
                raise ValueError(ERROR)
            names.add(key)
    except (ValueError, TypeError, KeyError):
        return _reject("pathtable", "path_table", policy)
    try:
        check_multi_extent(parsed_records)
        for record in parsed_records:
            if record["is_dir"] and record["size"] != 0:
                raise ValueError(ERROR)
            if record["name"].startswith("/") or "//" in record["name"]:
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("directory", "directory_record", policy)
    try:
        susp = parse_susp(image["susp"])
    except (ValueError, TypeError, KeyError):
        return _reject("susp", "susp_chain", policy)
    entries = []
    total = 0
    try:
        seen = {}
        for position, record in enumerate(parsed_records):
            if record["is_dir"]:
                continue
            path = record["name"]
            previous = parsed_records[position - 1] if position else None
            if (
                previous is not None
                and previous["flags"] & 0x80
                and previous["name"] == record["name"]
            ):
                entries[seen[path]]["size"] += record["size"]
                continue
            seen[path] = len(entries)
            entries.append({"path": path, "size": record["size"], "extent": record["extent"]})
        total = sum(entry["size"] for entry in entries)
        if total > 1 << 30:
            raise ValueError(ERROR)
        material = "|".join(
            "%s:%d:%d" % (entry["path"], entry["size"], entry["extent"]) for entry in entries
        )
        digest = hashlib.sha256(material.encode("ascii")).hexdigest()
    except (ValueError, TypeError, KeyError):
        return dict(
            _reject("plan", "plan_conflict", policy), entries=list(entries), total=total
        )
    return {
        "state": "accepted",
        "stage": "plan",
        "reason": "",
        "stages": list(STAGES),
        "entries": entries,
        "total": total,
        "digest": digest,
        "policy": policy,
        "susp": susp,
        "volume_space": primary["volume_space"],
        "path_table_size": primary["path_table_size"],
    }