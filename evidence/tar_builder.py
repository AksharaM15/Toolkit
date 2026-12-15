import os
import sys
import tarfile
from pathlib import Path


def build_deterministic_tar(source_dir: Path, output_tar: Path, fixed_mtime: int = 0) -> None:
    if not source_dir.exists() or not source_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {source_dir}")

    # Gather all regular files and sort by relative path for deterministic ordering
    entries: list[tuple[Path, str]] = []
    for root, _, files in os.walk(source_dir):
        for fname in files:
            full_path = Path(root) / fname
            if full_path.is_file() and not full_path.is_symlink():
                rel_path = full_path.relative_to(source_dir).as_posix()
                entries.append((full_path, rel_path))

    entries.sort(key=lambda item: item[1])

    output_tar.parent.mkdir(parents=True, exist_ok=True)

    # Uncompressed .tar (mode "w") avoids gzip timestamp/header variance unless needed
    with tarfile.open(name=output_tar, mode="w") as tf:
        for full_path, rel_path in entries:
            tarinfo = tarfile.TarInfo(name=rel_path)
            tarinfo.size = full_path.stat().st_size
            tarinfo.mtime = fixed_mtime
            tarinfo.uid = 0
            tarinfo.gid = 0
            tarinfo.uname = ""
            tarinfo.gname = ""
            tarinfo.mode = 0o644
            tarinfo.type = tarfile.REGTYPE

            with open(full_path, "rb") as src_file:
                tf.addfile(tarinfo, fileobj=src_file)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python tar_builder.py <source_dir> <output_tar>", file=sys.stderr)
        sys.exit(1)

    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    build_deterministic_tar(src, dst)
    print(f"[+] Wrote deterministic archive: {dst}", file=sys.stderr)
