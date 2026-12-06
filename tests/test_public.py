"""Public smoke tests for the ISO9660 tree reader."""

from __future__ import annotations

import pytest

from iso9660 import STAGES, parse_record, profile, record_name, run_tree


def descriptor(kind=1, volume=100, table=4096, root=18, version=1, ident="CD001"):
    return {
        "type": kind,
        "id": ident,
        "version": version,
        "volume_space": {"le": volume, "be": volume},
        "path_table_size": {"le": table, "be": table},
        "root_extent": root,
    }


def record(name="A.TXT;1", extent=20, length=34, flags=0, is_dir=False, size=10):
    return {
        "name": name,
        "extent": extent,
        "length": length,
        "flags": flags,
        "is_dir": is_dir,
        "size": size,
    }


def image(descriptors=None, path_table=None, records=None, susp=None):
    return {
        "descriptors": descriptors if descriptors is not None else [descriptor()],
        "path_table": path_table if path_table is not None else [{"level": 1, "parent": 0, "name": "ROOT"}],
        "records": records if records is not None else [record()],
        "susp": susp if susp is not None else {"sp": True, "entries": []},
    }


def test_primary_descriptor_comes_first():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["sector"] == 2048
    out = run_tree(image())
    assert out["state"] == "accepted" and out["volume_space"] == 100
    swapped = image(descriptors=[descriptor(kind=2), descriptor()])
    assert run_tree(swapped)["stage"] == "descriptor"


def test_both_endian_halves_agree():
    odd = descriptor()
    odd["volume_space"] = {"le": 100, "be": 101}
    assert run_tree(image(descriptors=[odd]))["stage"] == "descriptor"
    table = descriptor()
    table["path_table_size"] = {"le": 4096, "be": 4095}
    assert run_tree(image(descriptors=[table]))["stage"] == "descriptor"


def test_directory_record_length_is_even():
    assert parse_record(record(length=34))["length"] == 34
    with pytest.raises(ValueError):
        parse_record(record(length=35))
    with pytest.raises(ValueError):
        parse_record(record(length=256))


def test_version_suffix_rules():
    assert parse_record(record())["name"] == "A.TXT"
    assert record_name("DIR", True) == "DIR"
    with pytest.raises(ValueError):
        parse_record(record(name="A.TXT;2"))
    with pytest.raises(ValueError):
        parse_record(record(name="A.TXT"))
    with pytest.raises(ValueError):
        record_name("DIR;1", True)


def test_rock_ridge_requires_sp():
    entry = {"kind": "NM", "value": "long.txt", "cont": False}
    tagged = image(susp={"sp": True, "entries": [entry]})
    assert run_tree(tagged)["state"] == "accepted"
    missing = image(susp={"sp": False, "entries": [entry]})
    assert run_tree(missing)["stage"] == "susp"