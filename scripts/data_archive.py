"""Build or validate the website's complete data ZIP, including both runs."""
from pathlib import Path
from hashlib import sha256
from zipfile import ZipFile, ZIP_DEFLATED, ZipInfo
from argparse import ArgumentParser

if not __debug__:
    raise RuntimeError("Keep assertions enabled")
parser = ArgumentParser()
parser.add_argument("--pack", action="store_true")
args = parser.parse_args()
root = Path("public/evidence")
archive = Path("public/BSAAP-data.zip")
members = {p.relative_to(root).as_posix():p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}
members["DATA.md"] = Path("docs/DATA.md").read_bytes()
members["AGE-STUDY.md"] = Path("docs/AGE-STUDY.md").read_bytes()
members["SHA256SUMS"] = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name,data in members.items()).encode()
if args.pack:
    with ZipFile(archive, "w") as z:
        for name,data in members.items():
            entry=ZipInfo(name, date_time=(2026,1,1,0,0,0))
            entry.external_attr=0o100644 << 16
            z.writestr(entry,data,compress_type=ZIP_DEFLATED)
with ZipFile(archive) as z:
    assert z.namelist() == list(members)
    for name,data in members.items():
        assert z.read(name) == data, name
print("Verified",len(members),"archive members")
