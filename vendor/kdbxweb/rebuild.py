"""Rebuild the engine reader from the unmodified kdbxweb 2.1.1 npm archive."""
import argparse
import base64
import gzip
import hashlib
import io
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
UPSTREAM = "z+a2+BEzyK2kUh0xDekY7gwc9CkbzSetUyvc78NKVawxV06UG1KYbg9W9hZCJdQPYizIVePTvQsYUXIO1qtAhQ=="
TARGETS = {"package/lib/utils/xml-utils.ts", "package/dist/kdbxweb.js", "package/dist/kdbxweb.min.js"}


def patch_hunk():
    lines = (HERE / "protected-empty.patch").read_bytes().splitlines(keepends=True)[3:]
    before = b"".join(line[1:] for line in lines if line[:1] in (b" ", b"-"))
    after = b"".join(line[1:] for line in lines if line[:1] in (b" ", b"+"))
    return before, after


def replace_once(data, before, after):
    if data.count(before) != 1:
        raise ValueError("review the exact reader before applying the protected-empty patch")
    return data.replace(before, after)


def rebuild(archive, output):
    original = archive.read_bytes()
    if base64.b64encode(hashlib.sha512(original).digest()).decode() != UPSTREAM:
        raise ValueError("expected the reviewed upstream kdbxweb 2.1.1 archive")
    before, after = patch_hunk()
    targets = set()
    with tarfile.open(fileobj=io.BytesIO(original), mode="r:gz") as source, output.open("wb") as destination:
        with gzip.GzipFile(filename="", mode="wb", fileobj=destination, mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as result:
                for member in source:
                    data = source.extractfile(member).read() if member.isfile() else b""
                    if member.name in TARGETS:
                        targets.add(member.name)
                        if member.name.endswith(".min.js"):
                            # The upstream minifier names its node e and its decoded buffer r.
                            old = b"if(r.byteLength){const n=t.getSalt(r.byteLength);"
                            new = b'if(r.byteLength||e.nodeName==="Value"&&e.parentNode?.nodeName==="String"&&e.textContent===""){const n=t.getSalt(r.byteLength);'
                            data = replace_once(data, old, new)
                        else:
                            data = replace_once(data, before, after)
                        member.size = len(data)
                    result.addfile(member, io.BytesIO(data) if member.isfile() else None)
    if targets != TARGETS:
        raise ValueError("review the upstream package layout")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("upstream", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rebuild(args.upstream, args.output)
