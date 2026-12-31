"""Check supplementary training on unseen projected targets. No production artifact."""
from replay_classifier import (Counter, Path, sys, encode, project, requests, fit_url_model,
                               partitions, np, metrics, choose_threshold, file_hash, json, sha256)
from form_replay import observe
import base64
import pyarrow.parquet as pq
from replay_classifier import LINE


def load_requests(file, *, both=False, with_forwarded=False, with_cookies=False):
    for batch in pq.ParquetFile(file).iter_batches(2048):
        for row in batch.to_pylist():
            raw = base64.b64decode(row["raw_bytes_b64"])
            match = LINE.fullmatch(raw.partition(b"\n")[0].strip())
            row_data = (row["family"], match[1].decode(errors="replace") if match else "", observe(raw, both=both))
            if with_forwarded:
                from detexis_shield.forwarded import MAX_FIELDS, inspect_forwarded
                headers = raw.replace(b"\r\n", b"\n").partition(b"\n\n")[0].splitlines()[1:]
                values = [line.partition(b":")[2].strip() for line in headers
                          if line.partition(b":")[0].lower() == b"x-forwarded-for"]
                flags = {flag for value in values[:MAX_FIELDS] for flag in inspect_forwarded(value)}
                if with_cookies:
                    from detexis_shield.cookie_check import inspect_cookie
                    cookies = [line.partition(b":")[2].strip() for line in headers
                               if line.partition(b":")[0].lower() == b"cookie"]
                    flags.update(flag for value in cookies[:2] for flag in inspect_cookie(value))
                yield (*row_data, flags)
            else:
                yield row_data


def prepare_experiment(root):
    reserved = set()
    def key(path, query):
        return sha256(json.dumps([path, query]).encode()).digest()
    def reserve(path, query):
        reserved.add(key(path, query))
        return encode(path, query)
    _, fit, calibration, tests = partitions(root, reserve)
    scored = []
    for file in sorted(root.glob("audit-test-*.parquet")):
        for label, target, flag in load_requests(file):
            try:
                p = project({"target": target, "ua": ""})
            except ValueError:
                continue
            vector = reserve(p["path"], p["query_redacted"])
            if label in ("benign", "xss", "rce"):
                scored.append((label, vector, bool(flag)))
    source = root / "fit-train-00005.parquet"
    if file_hash(source) != "569911cecf816c176eba513a4161a17c939bdc9e8ebf2c0f3cf91ef659b2b2d1":
        raise ValueError("Unexpected training shard")
    extra, conflicts = {}, set()
    for label, target, _ in load_requests(source):
        if label not in ("benign", "rce", "xss"):
            continue
        try:
            p = project({"target": target, "ua": ""})
        except ValueError:
            continue
        pair = p["path"], p["query_redacted"]
        digest = key(*pair)
        if digest in reserved:
            continue
        y = int(label != "benign")
        if digest in extra and extra[digest][1] != y:
            conflicts.add(digest)
        extra[digest] = encode(*pair), y
    additions = [v for k, v in extra.items() if k not in conflicts]
    return fit, additions, calibration, tests, scored


def experiment(root):
    fit, additions, calibration, tests, scored = prepare_experiment(root)
    report = dict(alert_eligible=False, added=len(additions), positives=sum(y for _, y in additions))
    for name, data in (("existing", fit), ("supplemented", fit + additions)):
        model = fit_url_model(*zip(*data))
        x, y = zip(*calibration)
        threshold = choose_threshold(y, model.predict_proba(np.asarray(x))[:, 1], .0005)
        stats = {"threshold": float(threshold)}
        for label in ("benign", "xss", "rce"):
            rows = [(v, flag) for family, v, flag in scored if family == label]
            x, flags = zip(*rows)
            above = model.predict_proba(np.asarray(x))[:, 1] > threshold
            stats[label] = dict(scored=len(rows), model=int(above.sum()),
                                form=int(sum(flags)), either=int(np.logical_or(above, flags).sum()))
        for source, rows in tests:
            x, y = zip(*rows)
            stats[source] = metrics(y, model.predict_proba(np.asarray(x))[:, 1], threshold)
        report[name] = stats
    return report


if __name__ == "__main__":
    print(json.dumps(experiment(Path(sys.argv[1])), indent=2))
