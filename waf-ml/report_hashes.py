import argparse, hashlib, json, subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHUNK = 1 << 20


def _disk_sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def _blob_sha256(relative, ref):
    spec = f":{relative}" if ref == ":" else f"{ref}:{relative}"
    proc = subprocess.run(["git", "show", spec], cwd=ROOT,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode:
        raise RuntimeError(f"git show {spec} failed: {proc.stderr.decode(errors='replace').strip()}")
    return hashlib.sha256(proc.stdout).hexdigest()


def verify_and_write_hashes(file_paths, ref=":"):
    result = {}
    for path in file_paths:
        full = Path(path)
        if not full.is_absolute():
            full = ROOT / path
        relative = full.resolve().relative_to(ROOT).as_posix()
        disk_hash = _disk_sha256(full)
        blob_hash = _blob_sha256(relative, ref)
        if disk_hash != blob_hash:
            raise ValueError(
                f"{relative}: disk {disk_hash} != {ref} blob {blob_hash}; "
                "rewrite JSON with LF endings and re-stage before hashing")
        result[relative] = disk_hash
    return result


def main():
    parser = argparse.ArgumentParser(description="Hash closed files on disk, cross-checked against Git blob")
    parser.add_argument("paths", nargs="+")
    parser.add_argument("--ref", default=":", help="Git ref: ':' = staged blob, 'HEAD' = committed blob")
    args = parser.parse_args()
    print(json.dumps(verify_and_write_hashes(args.paths, ref=args.ref),
                     indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
