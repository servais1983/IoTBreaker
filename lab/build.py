"""Build the portable edition without package managers or network access."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(name):
    return (HERE / name).read_text(encoding="utf-8")


def digest(value):
    return "'sha256-" + b64encode(sha256(value.encode()).digest()).decode() + "'"


def build():
    source = read("index.html")
    css = read("lab.css")
    scripts = []
    hashes = []
    for file in ("catalogue.js", "engine.js", "art.js", "lab.js"):
        script = read(file)
        if "</script" in script.lower():
            raise ValueError(f"Unescaped closing tag in {file}")
        source = source.replace(f'<script defer src="{file}"></script>', "")
        scripts.append(f"<script>{script}</script>")
        hashes.append(digest(script))
    source = source.replace('<link rel="stylesheet" href="lab.css">', f"<style>{css}</style>")
    source = source.replace("style-src 'self'", "style-src " + digest(css))
    source = source.replace("script-src 'self'", "script-src " + " ".join(hashes))
    source = source.replace("</body>", "".join(scripts) + "</body>")
    if " src=" in source or any(tag not in source for tag in hashes + [digest(css)]):
        raise ValueError("Incomplete bundle")
    return source.encode("utf-8")


if __name__ == "__main__":
    path = HERE / "dist" / "IoTBreaker-Pentest-Lab.html"
    path.parent.mkdir(exist_ok=True)
    data = build()
    path.write_bytes(data)
    print(path.name, len(data), "bytes", sha256(data).hexdigest())
