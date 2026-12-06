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
MAX_TABLE = 32
MAX_SUSP_ENTRIES = 16
MAX_BYTES = 1 << 30
VERSION_SUFFIX = ";1"
MULTI_EXTENT = 0x80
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
    """Validate a both-endian field: the two halves must carry one value."""
    if not isinstance(value, dict) or set(value) != {"le", "be"}:
        raise ValueError(ERROR)
    little = _uint(value["le"], 0, high)
    big = _uint(value["be"], 0, high)
    if little != big:
        raise ValueError(ERROR)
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
    """Validate the descriptor set and return its unique primary descriptor."""
    if not isinstance(descriptors, list) or not descriptors:
        raise ValueError(ERROR)
    # The first descriptor of the set must be the primary volume descriptor.
    if not isinstance(descriptors[0], dict) or descriptors[0].get("type") != 1:
        raise ValueError(ERROR)
    primaries = 0
    parsed_primary = None
    for descriptor in descriptors:
        parsed = parse_descriptor(descriptor)
        if parsed["type"] == 1:
            primaries += 1
            parsed_primary = parsed
    # The whole set may contain exactly one primary volume descriptor.
    if primaries != 1:
        raise ValueError(ERROR)
    return parsed_primary


def record_name(name, is_dir):
    """Normalise one directory record name for the file tree."""
    text = _text(name, 1, 64)
    if is_dir:
        # Directory names never carry a version suffix.
        if ";" in text:
            raise ValueError(ERROR)
        return text
    # File names must end with the fixed ;1 version suffix, which is stripped.
    if not text.endswith(VERSION_SUFFIX) or ";" in text[: -len(VERSION_SUFFIX)]:
        raise ValueError(ERROR)
    base = text[: -len(VERSION_SUFFIX)]
    if not base:
        raise ValueError(ERROR)
    return base


def parse_record(record):
    """Validate one directory record header."""
    if not isinstance(record, dict):
        raise ValueError(ERROR)
    expected = {"name", "extent", "length", "flags", "is_dir", "size"}
    if set(record) != expected:
        raise ValueError(ERROR)
    length = _uint(record["length"], 34, 255)
    # Directory record lengths are always even.
    if length % 2:
        raise ValueError(ERROR)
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
        "size": _uint(record["size"], 0, MAX_BYTES),
    }


def check_multi_extent(records):
    """Validate the chained records of every multi extent file."""
    for position, record in enumerate(records):
        if not (record["flags"] & MULTI_EXTENT):
            continue
        # The final segment of a file must clear the continuation bit, so a
        # flagged record may never be the last record of the image.
        if position + 1 >= len(records):
            raise ValueError(ERROR)
        following = records[position + 1]
        # The next record must be the next segment of the same file, stored at
        # a strictly greater extent location.
        if following["name"] != record["name"]:
            raise ValueError(ERROR)
        if following["extent"] <= record["extent"]:
            raise ValueError(ERROR)
    return True


def _susp_value(entry):
    if not isinstance(entry, dict) or entry.get("kind") not in SUSP_KINDS:
        raise ValueError(ERROR)
    return entry


def _parse_nm_run(entries, start, kept):
    """Parse one consecutive run of NM entries, two segments at most."""
    run = []
    position = start
    while position < len(entries):
        entry = entries[position]
        if not isinstance(entry, dict) or entry.get("kind") != "NM":
            break
        run.append(entry)
        position += 1
    # NM continuation chains span at most two segments.
    if not run or len(run) > 2:
        raise ValueError(ERROR)
    for index, entry in enumerate(run):
        value = _text(entry["value"], 1, 64)
        if not isinstance(entry["cont"], bool):
            raise ValueError(ERROR)
        if len(run) == 1:
            # A lone NM with the continuation flag set has no second segment.
            if entry["cont"]:
                raise ValueError(ERROR)
        elif index == 0:
            # The first segment of a pair must ask for continuation.
            if not entry["cont"]:
                raise ValueError(ERROR)
        else:
            # The second and final segment must terminate the chain.
            if entry["cont"]:
                raise ValueError(ERROR)
        kept.append({"kind": "NM", "value": value, "cont": entry["cont"]})
    return position


def parse_susp(susp):
    """Validate the SUSP chain, including its continuation depth."""
    if not isinstance(susp, dict) or set(susp) != {"sp", "entries"}:
        raise ValueError(ERROR)
    if not isinstance(susp["sp"], bool):
        raise ValueError(ERROR)
    entries = susp["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_SUSP_ENTRIES:
        raise ValueError(ERROR)
    # Rock Ridge is only available once the root directory declares SP.
    if not susp["sp"] and entries:
        raise ValueError(ERROR)
    kept = []
    position = 0
    while position < len(entries):
        item = _susp_value(entries[position])
        kind = item["kind"]
        if kind == "NM":
            position = _parse_nm_run(entries, position, kept)
            continue
        if kind == "SL":
            target = _text(item["target"], 1, 255)
            # Symbolic links stay relative and may not escape with dotdot.
            if target.startswith("/"):
                raise ValueError(ERROR)
            for part in target.split("/"):
                if part in ("", ".", ".."):
                    raise ValueError(ERROR)
            kept.append({"kind": "SL", "target": target})
        elif kind == "CE":
            # Continuation areas nest at most one level deep.
            depth = _uint(item["depth"], 0, 1)
            kept.append({"kind": "CE", "depth": depth})
        elif kind == "TF":
            kept.append({"kind": "TF", "mtime": _uint(item["mtime"], 0, (1 << 32) - 1)})
        else:
            kept.append({"kind": "SP"})
        position += 1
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


def _validate_path_table(table):
    if not isinstance(table, list) or not 1 <= len(table) <= MAX_TABLE:
        raise ValueError(ERROR)
    names = set()
    for index, entry in enumerate(table):
        if not isinstance(entry, dict) or set(entry) != {"level", "parent", "name"}:
            raise ValueError(ERROR)
        level = _uint(entry["level"], 1, MAX_LEVEL)
        parent = _uint(entry["parent"], 0, len(table))
        name = _text(entry["name"], 1, 64)
        if index == 0:
            # The root entry sits at level one and references itself as zero.
            if parent != 0 or level != 1:
                raise ValueError(ERROR)
        else:
            if level < 2:
                raise ValueError(ERROR)
            # Sequence numbers are one based: parent must be an earlier entry
            # between the root (1) and this entry's own sequence number.
            if not 1 <= parent <= index + 1:
                raise ValueError(ERROR)
        key = (level, name)
        if key in names:
            raise ValueError(ERROR)
        names.add(key)


def run_tree(image, policy="strict"):
    """Walk descriptor, volume, pathtable, directory, susp and plan."""
    if policy not in ("strict", "tolerant"):
        raise ValueError(ERROR)
    if not isinstance(image, dict):
        raise ValueError(ERROR)
    if set(image) != {"descriptors", "path_table", "records", "susp"}:
        raise ValueError(ERROR)

    # Stage 1: descriptor set.
    try:
        primary = select_primary(image["descriptors"])
    except (ValueError, TypeError, KeyError):
        return _reject("descriptor", "descriptor_set", policy)

    # Stage 2: volume space bounds derived from the primary descriptor.
    try:
        volume = primary["volume_space"]
        if volume < 1 or volume > MAX_SECTORS:
            raise ValueError(ERROR)
        # Sector indices run from zero to volume-1: equality is already out.
        if primary["root_extent"] >= volume:
            raise ValueError(ERROR)
        if primary["path_table_size"] > volume * SECTOR:
            raise ValueError(ERROR)
        records = image["records"]
        if not isinstance(records, list) or not records:
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("volume", "volume_space", policy)

    # Stage 3: path table.
    try:
        _validate_path_table(image["path_table"])
    except (ValueError, TypeError, KeyError):
        return _reject("pathtable", "path_table", policy)

    # Stage 4: directory records.
    try:
        parsed_records = [parse_record(record) for record in records]
        for record in parsed_records:
            if record["extent"] >= volume:
                raise ValueError(ERROR)
            if record["is_dir"] and record["size"] != 0:
                raise ValueError(ERROR)
            if record["name"].startswith("/") or "//" in record["name"]:
                raise ValueError(ERROR)
        check_multi_extent(parsed_records)
    except (ValueError, TypeError, KeyError):
        return _reject("directory", "directory_record", policy)

    # Stage 5: SUSP / Rock Ridge chain.
    try:
        susp = parse_susp(image["susp"])
    except (ValueError, TypeError, KeyError):
        return _reject("susp", "susp_chain", policy)

    # Stage 6: plan. Output follows record order; any failure clears everything.
    entries = []
    try:
        seen = {}
        for position, record in enumerate(parsed_records):
            if record["is_dir"]:
                continue
            path = record["name"]
            previous = parsed_records[position - 1] if position else None
            if (
                previous is not None
                and not previous["is_dir"]
                and previous["flags"] & MULTI_EXTENT
                and previous["name"] == path
            ):
                # Continuation segment of a multi extent file: fold it in.
                entries[seen[path]]["size"] += record["size"]
                continue
            if path in seen:
                if policy == "strict":
                    raise ValueError(ERROR)
                # Tolerant policy keeps the first occurrence.
                continue
            seen[path] = len(entries)
            entries.append(
                {"path": path, "size": record["size"], "extent": record["extent"]}
            )
        total = sum(entry["size"] for entry in entries)
        if total > MAX_BYTES:
            raise ValueError(ERROR)
        material = "|".join(
            "%s:%d:%d" % (entry["path"], entry["size"], entry["extent"])
            for entry in entries
        )
        digest = hashlib.sha256(material.encode("ascii")).hexdigest()
    except (ValueError, TypeError, KeyError):
        return _reject("plan", "plan_conflict", policy)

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
