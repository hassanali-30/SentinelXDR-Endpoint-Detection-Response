import json
from unittest.mock import patch
from sentinelxdr import load_events


def test_event_ingest_validation(tmp_path):
    path = tmp_path / "events.json"
    good = {"event_type": "login", "severity": "low", "source": "edr", "entity": "host", "fields": {}}
    path.write_text(json.dumps([good]))
    assert load_events(str(path))[0].event_type == "login"
    for document in ({}, [None], [{**good, "fields": []}], [{**good, "entity": ""}], [{**good, "timestamp": 123}], [{**good, "unexpected": "value"}]):
        path.write_text(json.dumps(document))
        try:
            load_events(str(path))
        except ValueError:
            pass
        else:
            raise AssertionError("invalid event document accepted")


def test_event_ingest_size_limit(tmp_path):
    path = tmp_path / "events.json"
    path.write_bytes(b" " * 33)
    with patch("sentinelxdr.MAX_EVENT_FILE_BYTES", 32):
        try:
            load_events(str(path))
        except ValueError as error:
            assert "input limit" in str(error)
        else:
            raise AssertionError("oversized file accepted")
