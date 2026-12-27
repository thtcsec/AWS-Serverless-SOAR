"""Build Linux Lambda wheels and portable ZIP entry names on Windows."""

import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def main():
    root = Path(__file__).resolve().parents[1]
    out = root / "dist/soar-lambda-unsigned.zip"
    out.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        build = Path(tmp) / "deps"
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "-r",
                str(root / "src/requirements.txt"),
                "-t",
                str(build),
                "--platform",
                "manylinux2014_x86_64",
                "--implementation",
                "cp",
                "--python-version",
                "3.12",
                "--only-binary=:all:",
                "--no-compile",
            ],
            check=True,
        )
        archive = Path(tmp) / "lambda.zip"
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as package:
            policy = root / "config/soar_policy.json"
            if policy.parent.is_symlink() or policy.is_symlink():
                raise ValueError("Unsafe policy path")
            package.write(policy, "config/soar_policy.json")
            for base, source in [(build, build), (root, root / "src")]:
                for path in source.rglob("*"):
                    if (
                        path.is_symlink()
                        or path.name.startswith(".env")
                        or (
                            path.suffix.lower() in {".key", ".pem", ".p12"}
                            and path not in {build / "certifi/cacert.pem", build / "botocore/cacert.pem"}
                        )
                        or ".tfstate" in path.name
                    ):
                        raise ValueError("Unsafe file in package input")
                    if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                        if base == root and path.suffix != ".py":
                            continue
                        package.write(path, path.relative_to(base).as_posix())
        archive.replace(out)
    print("Unsigned ZIP for AWS Signer", out)


if __name__ == "__main__":
    main()
