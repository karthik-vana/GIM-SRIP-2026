"""Read the saved trial evidence independently of the JavaScript process."""
from pathlib import Path
from itertools import product
from math import ceil
from hashlib import sha256
import csv
import gzip
import json
import io
import sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from verify import check
from check_propagation import check_run

if not __debug__:
    raise RuntimeError("Do not disable assertions")

root = Path("public/evidence")
lags = [0, 20, 50, -1]
seeds = [1729, 2027]
sources = {"src/audit.ts", "src/crypto.ts", "src/protocol.ts", "src/status.ts",
           "scripts/status-authority.ts", "scripts/age-study.ts", "docs/AGE-STUDY.md"}


def schedule(seed):
    grid = list(product(range(1, 81), lags, [False, True], [30, 35]))
    for index in range(len(grid)-1, 0, -1):
        seed = seed * 16807 % 2147483647
        pos = (index+1) * seed // 2147483647
        grid[index], grid[pos] = grid[pos], grid[index]
    return grid


def verify_notice(n, issuer):
    values = ["BSAAP/2/status", n["sid"], n["serial"], n["version"], n["issued"], n["revoked"]]
    assert type(n["version"]) is int and n["version"] >= 0
    assert len(n["sid"]) == 64 and len(n["serial"]) == 48 and len(n["signature"]) == 128
    raw = bytes.fromhex(n["signature"])
    der = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    issuer.verify(der, json.dumps(values, separators=(",", ":")).encode(), ec.ECDSA(hashes.SHA256()))


def read(path, seed, seen):
    key = f"age-{seed}"
    meta = json.loads((path/(key+".json")).read_text())
    assert meta["seed"] == seed and meta["count"] == 1280 and meta["platform"] == "linux"
    assert set(meta["sources"]) == sources
    for file, value in meta["sources"].items():
        assert sha256(Path(file).read_bytes()).hexdigest() == value, file
    packed = (path/(key+".jsonl.gz")).read_bytes()
    assert sha256(packed).hexdigest() == meta["sha256"]
    issuer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(meta["key"]))
    previous = -1
    sample = []
    for case, raw in zip(schedule(seed), gzip.decompress(packed).splitlines(), strict=True):
        rec = json.loads(raw)
        t, n, proof = (rec[k] for k in ("trial", "notice", "proof"))
        target, lag, revoked, limit = case
        assert t == dict(targetMs=target, lag=lag, revoked=revoked, maxAgeMs=limit)
        assert n["sid"] not in seen
        seen.add(n["sid"])
        verify_notice(n, issuer)
        origin, at, first = (rec[k] for k in ("origin", "at", "first"))
        assert previous < origin and at >= origin + target * 1000
        previous = at
        assert n["issued"] <= n["applied"] <= at
        if n["version"] == 0:
            assert first is None and n["applied"] <= origin and n["revoked"] is False
        else:
            assert n["revoked"] is revoked and lag >= 0
            assert origin <= n["issued"] <= n["applied"] - lag * 1000
            assert origin + lag*1000 <= first <= n["applied"]
        age = at - n["issued"]
        result = "revoked" if n["revoked"] else ("expired" if age >= limit*1000 else "delivered")
        assert result == rec["outcome"]
        check(proof, proof["publicKey"], proof["head"])
        a, b, close = proof["rows"]
        assert a[2:5] == ["enroll", n["serial"], "issued"] and b[2] == "enroll" and a[3] != b[3]
        assert close[2:5] == ["close", n["sid"], result]
        sample.append(dict(seed=seed, target_ms=target, lag_ms=lag, revoked=int(revoked),
                           limit_ms=limit, check_us=at-origin, age_us=age,
                           version=n["version"], observed_revoked=int(n["revoked"]), outcome=result))
    return sample


def describe(sample):
    deltas = sorted(row["check_us"]-1000*row["target_ms"] for row in sample)
    def counts(trials, truth, error):
        relevant = [r for r in trials if r["revoked"] == truth]
        assert len(relevant) in (80,320)
        return sum(r["outcome"] == error for r in relevant)
    cells = []
    for lag in [*lags,None]:
        row = []
        for truth, error in [(1, "delivered"), (0, "expired")]:
            for limit in (30,35):
                subset = [r for r in sample if r["limit_ms"]==limit and (lag is None or r["lag_ms"]==lag)]
                row.append(counts(subset,truth,error))
        cells.append(row)
    band = [sum(r["revoked"] == truth and not r["observed_revoked"] and 30000 <= r["age_us"] < 35000
                for r in sample) for truth in [1,0]]
    slippage = [deltas[ceil(p*len(sample))-1]/1000 for p in (.5,.95)]
    return dict(cells=cells,band=band,slippage=slippage)


def validate(path=root/"age", write=False):
    seen = set()
    sets = [read(path, seed, seen) for seed in seeds]
    assert len(seen) == 2560
    summary = [describe(rows) for rows in sets]
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=list(sets[0][0]),lineterminator="\n")
    writer.writeheader()
    for rows in sets:
        writer.writerows(rows)
    for key, value in [("summary.json",json.dumps(summary,indent=2)+"\n"),("observations.csv",output.getvalue())]:
        if write:
            (path/key).write_text(value)
        else:
            assert (path/key).read_bytes() == value.encode(), key
    print("Verified 2,560 distinct sessions, status signatures and journal checkpoints")
    print(summary)
    return summary


def release_check():
    rows = check_run(root/"release-check")
    return [sum(r["truth"]==truth and r["outcome"]==error and r["policy"]==policy for r in rows)
            for truth,error in [("revoked","delivered"),("active","expired")] for policy in ("cached","bounded")]


if __name__ == "__main__":
    from argparse import ArgumentParser
    parser=ArgumentParser()
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--folder",type=Path,default=root/"age")
    args=parser.parse_args()
    validate(args.folder, args.write)
    print("Separate release check", release_check())
