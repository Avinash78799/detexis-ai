import json
from pathlib import Path


def test_single_flow_only(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from cic_observations import unique_label

    flow = (100, 10, "BENIGN")
    assert unique_label([flow], 100) == "BENIGN"
    assert unique_label([flow], 169.9) == "BENIGN"
    assert unique_label([flow], 170) is None
    assert unique_label([flow, flow], 101) is None
    assert unique_label([], 101) is None


def test_partition_and_rejection(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from compare_sources import partition, vector

    features = dict(payload_len=50, special_char_ratio=0.1, num_params=2, path_depth=1)
    assert vector(features) == (50, 0.1, 2, 1)
    assert partition(vector(features)) == partition(vector(dict(features, label=1)))
    report = json.loads(Path("ml/source-comparison.json").read_text())
    assert report["deployable"] is False
    assert sum(x["rows"] for x in report["splits"].values()) == 97065
    for model in report["models"].values():
        assert sum(x["rows"] for x in model["cic"].values()) == 270
        benign = model["cic"]["BENIGN"]
        assert benign["flagged"] / benign["rows"] > report["target"]
