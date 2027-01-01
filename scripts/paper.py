"""Package exactly the editable review manuscript and verify its clean rebuild."""
import argparse
import os
import re
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

main = Path("BSAAP_Paper.tex")
paper = Path("public/BSAAP.pdf")
bundle = Path("public/BSAAP-LaTeX.zip")
sources = sorted([main, *Path("paper").glob("*.tex"), *Path("paper").glob("*.pdf")])
args = argparse.ArgumentParser()
args.add_argument("--pack", action="store_true", help="Create or replace the source ZIP")
args.add_argument("--compile", action="store_true", help="Check reproducibility with latexmk and Poppler")
options = args.parse_args()

if not __debug__:
    raise RuntimeError("Do not use Python optimization")
text = main.read_text()
body, references = text.split(r'\section*{References}')
keys = re.findall(r'\\refitem\{([^}]+)\}', references)
citations = re.findall(r'\[([^]\n]+)\]', body)
assert len(keys) == len(set(keys)) > 0
for key in keys:
    assert any(key in cite for cite in citations), f"Uncited entry {key}"
for cite in citations:
    if re.search(r'\b(?:19|20)\d\d\b',cite):
        for item in re.split(r'(?<=\d), (?=[A-Z][a-z]+ [^.]*?\d{4})', cite):
            assert any(key in item for key in keys), f"Missing reference {item}"
assert paper.read_bytes().startswith(b"%PDF")
if options.pack:
    with ZipFile(bundle, "w") as archive:
        for file in sources:
            entry = ZipInfo(str(file), date_time=(2026,1,1,0,0,0))
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, file.read_bytes(), compress_type=ZIP_DEFLATED)
with ZipFile(bundle) as archive:
    assert archive.namelist() == [str(file) for file in sources]
    for file in sources:
        assert archive.read(str(file)) == file.read_bytes(), f"Out of date source {file}"
    print(f"Verified {len(keys)} cited entries and {len(sources)} source files")
    if options.compile:
        def extract(path):
            return run(["pdftotext","-layout",path,"-"],capture_output=True,check=True).stdout
        with TemporaryDirectory() as name:
            folder = Path(name)
            archive.extractall(folder)
            result = run(["latexmk", "-pdf","-halt-on-error","-interaction=nonstopmode",main],
                         capture_output=True, cwd=folder, env={**os.environ, "TEXINPUTS": ".:"})
            if result.returncode:
                raise SystemExit(result.stdout.decode(errors="replace")[-2000:])
            log = (folder/main.with_suffix(".log")).read_text(errors="replace")
            assert not re.search(r"Overfull|undefined references|undefined citations|multiply defined",log)
            pdf = folder/main.with_suffix(".pdf")
            rendered = extract(pdf)
            assert rendered == extract(paper) and b"??" not in rendered
            print(f"Clean rebuild matched the published download text across {rendered.count(bytes([12]))} pages")
