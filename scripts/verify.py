"""Independent reader of the public v2 evidence bundle. Run without -O."""
from pathlib import Path
import csv
import json
import hashlib
import math
import sys
from itertools import product
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes

if not __debug__:
    raise RuntimeError("Run without optimization to enable validation")
base = Path("public/evidence")


def digest(x):
    return hashlib.sha256(json.dumps(x, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def check(proof, key, expected):
    """Require a trusted key and known head to check provenance and freshness."""
    assert proof['publicKey'] == key and proof['head'] == expected
    previous = '0' * 64
    assert proof['rows']
    for i, row in enumerate(proof['rows']):
        assert len(row) == 6 and row[0] == i and row[-1] == previous
        previous = digest(row)
    assert previous == expected
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(key))
    sig = proof['signature']
    assert len(sig) == 128
    der = utils.encode_dss_signature(int(sig[:64], 16), int(sig[64:], 16))
    msg = ['BSAAP/2/checkpoint', len(proof['rows']), expected]
    pub.verify(der, bytes.fromhex(digest(msg)), ec.ECDSA(utils.Prehashed(hashes.SHA256())))


def anchor(path):
    a = json.loads(Path(path).read_text())
    p, tx, receipt = a['proof'], a['transaction'], a['receipt']
    check(p, p['publicKey'], p['head'])
    assert tx['input'] == a['commitment'] == '0x'+digest(['BSAAP/2/anchor', p['publicKey'], len(p['rows']), p['head']])
    assert tx['hash'] == receipt['transactionHash'] and tx['blockHash'] == receipt['blockHash']
    assert tx['chainId'] == '0x7a69' and receipt['status'] == '0x1'
    print("Verified audit links, ECDSA signature and local receipt consistency", path)


def samples(file, folder):
    with (folder/(file+'.csv')).open() as f:
        return list(csv.DictReader(f))


def compare(series, summary):
    values = sorted(map(float, series))
    assert len(values) == summary['n'] and all(map(math.isfinite, values))
    for pct in [25, 50, 75, 95]:
        assert values[math.ceil(len(values)*pct/100)-1] == summary['p'+str(pct)]


def validate_run(folder):
    for path, sha in json.loads((folder/'environment.json').read_text())['sources'].items():
        assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == sha
    data = json.loads((folder/'summary.json').read_text())
    t = samples('latency', folder)
    assert sorted(int(x['trial']) for x in t) == list(range(300))
    for k, values in data['times'].items():
        compare((x[k] for x in t), values)
    for r in t:
        assert all(float(r[k]) > 0 for k in data['times'])
        for col, parts in [('handshake', ['request', 'challenge', 'keys']), ('total', ['enrollment','handshake','exchange','audit'])]:
            assert math.isclose(float(r[col]), sum(float(r[k]) for k in parts))
    load = samples('load', folder)
    assert sorted((int(r['pairs']), int(r['block'])) for r in load) == list(product([1,4,16,64],range(20)))
    for b in data['batches']:
        subset = [r for r in load if int(r['pairs']) == b['pairs']]
        compare([r['batch_ms'] for r in subset], b['batch'])
        compare([1000*b['pairs']/float(r['batch_ms']) for r in subset], b['rate'])
    costs, rev = samples('overhead', folder), samples('revocation', folder)
    policies = ['snapshot','entry','release']
    assert len(rev) == 384 and len(costs) == 180
    assert {p['policy'] for p in data['policies']} == set(policies)
    assert {(r['policy'],r['phase'],r['peer'],int(r['repeat']),int(r['queued'])) for r in rev} == set(product(
        policies,['pending','queued'],['sender','receiver'],range(4),range(1,9)))
    for r in rev:
        q, n, d, u = (int(r[k]) for k in ['queued','delivered','denied','unattempted'])
        assert q == n+d+u and d in [0,1] and min(n,d,u)>=0
        assert n == (q if r['policy']=='snapshot' else int(r['policy']=='entry' and r['phase']=='pending'))
    by_block = {(r['policy'],int(r['block'])): float(r['batch_ms'])*1000/32 for r in costs}
    for p in data['policies']:
        group = [r for r in rev if r['policy']==p['policy']]
        assert p['trials'] == len(group) == 128
        for phase in ['queued','pending']:
            subset = [r for r in group if r['phase']==phase]
            assert sum(int(r['queued']) for r in subset) == p['perPhase'] == 288
            assert sum(int(r['delivered']) for r in subset) == p[phase]
        values = [by_block[p['policy'],i] for i in range(60)]
        compare(values, p['cost'])
        compare([v-by_block['snapshot',i] for i,v in enumerate(values)], p['difference'])
    print("Verified source fingerprints, sample design, outcomes and all summary quantiles")
    return data


def validate():
    initial = validate_run(base)
    repeat = validate_run(base/'repeat')
    for a,b in zip(initial['policies'], repeat['policies'], strict=True):
        for key in ['policy','trials','queued','pending','perPhase']:
            assert a[key] == b[key]
    anchor(base/'anchor.json')
    return repeat


if __name__ == '__main__':
    if len(sys.argv) == 4:
        check(json.loads(Path(sys.argv[1]).read_text()), *sys.argv[2:])
        print("Signature and chain matched the supplied pins")
    elif len(sys.argv) == 2:
        anchor(sys.argv[1])
    else:
        validate()
