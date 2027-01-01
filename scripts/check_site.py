"""Compare every production object with an existing dist build using HTTPS."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen


def check(f):
    url = "https://bsaap-gim.vercel.app/" + str(f.relative_to("dist"))
    with urlopen(url, timeout=30) as response:
        if response.status != 200 or response.read() != f.read_bytes():
            raise ValueError(f"Deployed bytes differ at {url}")
        if f.name == "index.html":
            if "frame-ancestors 'none'" not in response.headers.get("Content-Security-Policy", ""):
                raise ValueError("Missing frame protections")
            if response.headers.get("X-Content-Type-Options") != "nosniff":
                raise ValueError("Missing content type protection")
    return f


if __name__ == "__main__":
    if not Path("dist/index.html").is_file():
        raise SystemExit("Build the site before comparing it")
    with ThreadPoolExecutor(max_workers=4) as pool:
        files = list(pool.map(check, (p for p in Path('dist').rglob('*') if p.is_file())))
    print(f"Confirmed {len(files)} production files and security headers")
