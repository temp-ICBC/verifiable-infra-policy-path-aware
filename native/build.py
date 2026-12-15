"""Build the offline native evidence adapter from a pinned upstream SCION checkout."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


REVISION = "2c6b1976644970af8ab003d54c288c08595cddc3"
HERE = Path(__file__).resolve().parent


def cached_repo(link, output_base):
    if link.is_dir():
        return link.resolve()
    # Bazel's content-addressed cache can be relocated with its checkout.
    original = str(link.readlink())
    suffix = "/cache/repos/v1/contents/"
    if suffix not in original:
        raise ValueError(f"Missing Bazel repository {link.name}")
    candidate = output_base.parent / suffix.strip("/") / original.split(suffix)[1]
    return candidate.resolve(strict=True)


def link_sources(src, name, repo):
    dest = src / name
    # Never create lookup links through a source checkout.
    if any(p.is_symlink() for p in dest.parents if p != src.parent):
        raise ValueError(f"Nested modules need a Go module cache: {name}")
    if dest.exists():
        if dest.resolve() != repo:
            raise ValueError(f"Ambiguous cached module {name}")
        return
    dest.parent.mkdir(exist_ok=True, parents=True)
    dest.symlink_to(repo, target_is_directory=True)


def bazel_toolchain(checkout, base, tmp, env):
    external = base / "external"
    sdk = cached_repo(external / "rules_go++go_sdk+main___download_0_linux_amd64", base)
    gopath = tmp / "gopath"
    src = gopath / "src"
    link_sources(src, "github.com/scionproto/scion", checkout)
    for link in sorted(external.glob("gazelle++go_deps+*")):
        if link.name.startswith("@") or link.name.endswith(".marker"):
            continue
        repo = cached_repo(link, base)
        mod = repo / "go.mod"
        if mod.is_file():
            match = re.search(r'^module\s+"?([^\s"]+)', mod.read_text(), re.MULTILINE)
            if not match:
                raise ValueError(f"Malformed go.mod in {link}")
            name = match.group(1)
        elif link.name == "gazelle++go_deps+com_github_munnerz_goautoneg":
            name = "github.com/munnerz/goautoneg"
        else:
            continue
        link_sources(src, name, repo)
    env.update(GOROOT=str(sdk), GOPATH=str(gopath), GO111MODULE="off", GOPROXY="off")
    return str(sdk / "bin/go"), []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="SCION checkout at the documented revision")
    parser.add_argument("binary", type=Path, help="where to write scion-evidence")
    parser.add_argument("--bazel-output-base", type=Path, help="use this checkout's populated Linux/amd64 Bazel dependency cache offline")
    parser.add_argument("--test", action="store_true")
    parser.add_argument("--benchmark", action="store_true", help="repeat both in-memory native verification workloads in five one-second samples")
    args = parser.parse_args()
    checkout = args.checkout.resolve(strict=True)
    revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    if revision != REVISION:
        parser.error(f"SCION checkout must be at {REVISION}")
    subprocess.run(["git", "-C", str(checkout), "diff", "--quiet", "HEAD", "--"], check=True)
    with tempfile.TemporaryDirectory(prefix="scion-evidence-build-") as scratch:
        tmp = Path(scratch)
        env = {**os.environ, "CGO_ENABLED": "0", "SCION_EVIDENCE_FIXTURE": str(HERE / "fixture")}
        if args.bazel_output_base:
            go, flags = bazel_toolchain(checkout, args.bazel_output_base.resolve(strict=True), tmp, env)
        else:
            go, flags = shutil.which("go"), ["-mod=readonly"]
            if not go:
                parser.error("Go toolchain missing")
        files = [str(HERE / p) for p in ("main.go", "generate.go")]
        subprocess.run([go, "build", *flags, "-trimpath", "-o", str(args.binary.resolve()), *files], cwd=checkout, env=env, check=True)
        if args.test:
            subprocess.run([go, "test", *flags, "-v", *files, str(HERE / "native_test.go")], cwd=checkout, env=env, check=True)
        if args.benchmark:
            subprocess.run([go, "test", *flags, "-run", "^$", "-bench", "^BenchmarkNativeNormalization", "-benchtime=1s", "-count=5", *files, str(HERE / "native_test.go")], cwd=checkout, env=env, check=True)


if __name__ == "__main__":
    main()
