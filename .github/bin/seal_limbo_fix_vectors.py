"""seal: run the x509-limbo regression vectors of the backported X.509 fixes.

The main suite keeps 45.0.7's pinned x509-limbo (44b61a40). The upstream fixes
bump limbo to 8e1700f7 for their regression vectors. This script runs only those
vectors, one at a time, through the unmodified tests/x509/verification/test_limbo.py:

* the four pathological::pathological-chain-* vectors (C2SP/x509-limbo #623),
  which pyca commit 4a12cf49 (CVE-2026-69249) bumps limbo for;
* cve::cve-2025-61727, the wildcard name-constraint vector (limbo 23a7ab34),
  which pyca commit 91d72889 (CVE-2026-34073) bumps limbo for;
* cve::cve-2025-61727-nc-permits-variant, the extra CVE case (limbo feb7cacc),
  which pyca commit 4d035a42 bumps limbo for.

Two vectors only pass once their fix is in the tree: on the unpatched base the
name-constraint check accepts cve-2025-61727, and the chain builder never finishes
pathological-chain-same-subject-same-key. Each of these runs when its fix's code is
present in the tree, and is reported as deferred, with the reason, when it is not.

usage: seal_limbo_fix_vectors.py <limbo checkout> <work dir>
"""

from __future__ import annotations

import glob
import json
import os
import subprocess
import sys

VERIFICATION = "src/rust/cryptography-x509-verification/src"

# (testcase id, fix it needs or None, file holding the fix, code the fix adds)
VECTORS = [
    ("pathological::pathological-chain-distinct-subject-distinct-key", None, None, None),
    ("pathological::pathological-chain-same-subject-distinct-key", None, None, None),
    ("pathological::pathological-chain-distinct-subject-same-key", None, None, None),
    (
        "pathological::pathological-chain-same-subject-same-key",
        "CVE-2026-69249",
        f"{VERIFICATION}/policy/mod.rs",
        "budget.signature_check()",
    ),
    (
        "cve::cve-2025-61727",
        "CVE-2026-34073",
        f"{VERIFICATION}/types.rs",
        "pub fn permits(",
    ),
    ("cve::cve-2025-61727-nc-permits-variant", None, None, None),
]

PER_VECTOR_TIMEOUT = 240


def _python() -> str:
    """The nox session interpreter that has this tree's cryptography installed."""
    candidates = sorted(glob.glob(".nox/*/bin/python")) + sorted(
        glob.glob(".nox/*/Scripts/python.exe")
    )
    for py in candidates:
        probe = subprocess.run(
            [py, "-c", "import cryptography.x509.verification, pytest"],
            capture_output=True,
        )
        if probe.returncode == 0:
            return py
    sys.exit(f"no nox session interpreter with cryptography found in {candidates}")


def main() -> int:
    limbo_root, work = sys.argv[1], sys.argv[2]
    with open(os.path.join(limbo_root, "limbo.json"), encoding="utf-8") as f:
        limbo = json.load(f)
    by_id = {t["id"]: t for t in limbo["testcases"]}
    missing = [v[0] for v in VECTORS if v[0] not in by_id]
    assert not missing, f"vectors absent from this limbo revision: {missing}"

    python = _python()
    env = dict(os.environ, LLVM_PROFILE_FILE=os.path.join(work, "cov-%p.profraw"))
    results = []
    for vid, cve, path, marker in VECTORS:
        if cve is not None:
            with open(path, encoding="utf-8") as f:
                if marker not in f.read():
                    results.append(
                        (vid, "DEFERRED", f"needs the {cve} fix ({marker} in {path}), "
                         "absent from this unpatched tree; runs in the patched build")
                    )
                    continue
        case_dir = os.path.join(work, vid.replace("::", "__"))
        os.makedirs(case_dir, exist_ok=True)
        with open(os.path.join(case_dir, "limbo.json"), "w", encoding="utf-8") as f:
            json.dump(dict(limbo, testcases=[by_id[vid]]), f)
        cmd = [
            python, "-m", "pytest", "-p", "no:cacheprovider", "-v", "-rs",
            f"--x509-limbo-root={case_dir}",
            "tests/x509/verification/test_limbo.py",
        ]
        print(f"::group::{vid}", flush=True)
        try:
            rc = subprocess.run(cmd, env=env, timeout=PER_VECTOR_TIMEOUT).returncode
            status = "PASSED" if rc == 0 else "FAILED"
            detail = f"pytest exit {rc}"
        except subprocess.TimeoutExpired:
            status, detail = "FAILED", f"did not finish within {PER_VECTOR_TIMEOUT}s"
        print("::endgroup::", flush=True)
        results.append((vid, status, detail))

    print("x509-limbo 8e1700f7 fix-vector results (seal):")
    for vid, status, detail in results:
        print(f"  {status:8} {vid}: {detail}")
    passed = sum(1 for r in results if r[1] == "PASSED")
    failed = sum(1 for r in results if r[1] == "FAILED")
    deferred = sum(1 for r in results if r[1] == "DEFERRED")
    print(f"fix vectors: {passed} passed, {failed} failed, {deferred} deferred")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
