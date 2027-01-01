"""Reconstruct the decision for each observed release using the recorded clock."""
from pathlib import Path
from itertools import product
import csv
import json
import hashlib


def check_run(directory, expected=None):
    env = json.loads((directory / "propagation-run.json").read_text())
    source = directory / "propagation.csv"
    assert hashlib.sha256(source.read_bytes()).hexdigest() == env["sha256"]
    files = {
        "scripts/propagation.ts", "scripts/status-authority.ts", "src/status.ts",
        "src/protocol.ts", "src/crypto.ts", "src/audit.ts"
    }
    assert set(env["sources"]) == files
    for file in files:
        assert hashlib.sha256(Path(file).read_bytes()).hexdigest() == env["sources"][file]
    assert env["maxAgeUs"] == 30000 and env["heartbeatMs"] == 10
    with source.open() as data:
        rows = list(csv.DictReader(data))
    delays = [0,20,50,-1]
    arms = ["cached", "bounded"]
    pending = set(product(range(10),arms,["active","revoked"],delays,[10,40,70]))
    assert len(rows) == env["count"] == len(pending) == 480
    for i, r in enumerate(rows):
        policy, truth, lag, target = r["policy"], r["truth"], int(r["lag_ms"]), int(r["target_ms"])
        pending.remove((int(r["repeat"]),policy,truth,lag,target))
        check, version, issue, applied = [int(r[f]) for f in ("check_us","version","issued_us","applied_us")]
        assert check >= 1000*target and version >= 0 and issue <= applied <= check
        if not version:
            assert applied <= 0 and r["first_update_us"] == ""
        else:
            first = int(r["first_update_us"])
            assert lag >= 0 and issue >= 0 and applied - issue >= lag*1000
            assert lag*1000 <= first <= applied
        revoked = truth == 'revoked' and version > 0
        expired = policy == "bounded" and check-issue >= env["maxAgeUs"]
        actual = "revoked" if revoked else "expired" if expired else "delivered"
        assert actual == r["outcome"], (i,r)
    assert not pending
    if expected is None:
        return rows
    from bisect import bisect_left
    def ages(truth):
        return sorted(int(r["check_us"])-int(r["issued_us"]) for r in rows
                      if r["truth"] == truth and (truth == "active" or int(r["version"]) == 0))
    active, stale = ages("active"), ages("revoked")
    assert len(active) == 240
    for limit,point in zip(range(5,81,5),expected["replay"],strict=True):
        assert point == dict(limit=limit, attempts=len(active),
                             late=bisect_left(stale,limit*1000),
                             withheld=len(active)-bisect_left(active,limit*1000))
    for group, lag in zip([expected["total"], *expected["conditions"]], [None,*delays],strict=True):
        assert group.get("lag") == lag
        for arm in arms:
            sample = [r for r in rows if r["policy"] == arm and (lag is None or int(r["lag_ms"]) == lag)]
            late = sum(r["truth"] == "revoked" and r["outcome"] == "delivered" for r in sample)
            withheld = sum(r["truth"] == "active" and r["outcome"] == "expired" for r in sample)
            assert group[arm] == dict(late=late, withheld=withheld, attempts=len(sample)//2)
    return rows


def validate_propagation():
    if not __debug__:
        raise RuntimeError("Keep assertions enabled")
    root = Path("public/evidence")
    outcomes = json.loads((root / "propagation-summary.json").read_text())
    assert len(outcomes) == 2
    first, repeat = (check_run(folder, run) for folder,run in zip([root,root/"repeat"],outcomes))
    assert first != repeat
    print("Verified 960 signed-status experiment observations and every dashboard aggregate")
    return outcomes


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 2:
        if not __debug__:
            raise RuntimeError("Keep assertions enabled")
        print(len(check_run(Path(sys.argv[1]))), "new single-message outcomes verified")
    else:
        validate_propagation()
