# Version Checks

Run these before relying on any package-specific API or CLI flag.
If a check fails, do not assume the API; pick the next-best tool instead.

## Python packages

```bash
python3 - <<'PY'
from importlib.metadata import version, PackageNotFoundError

packages = [
    ("pyghidra",        "pyghidra"),
    ("r2pipe",          "r2pipe"),
    ("pwntools",        "pwntools"),
    ("z3-solver",       "z3-solver"),
    ("capstone",        "capstone"),
    ("keystone-engine", "keystone-engine"),
    ("unicorn",         "unicorn"),
    ("angr",            "angr"),
    ("lief",            "lief"),
]

for display, pkg in packages:
    try:
        print(f"{display}=={version(pkg)}")
    except PackageNotFoundError:
        print(f"{display}==NOT_INSTALLED")

# Triton is source-installed; importlib.metadata has no entry
try:
    import triton
    ver = getattr(triton, "__version__", None) or getattr(triton, "VERSION", "UNKNOWN")
    print(f"triton=={ver}")
except ImportError as e:
    print(f"triton==NOT_IMPORTABLE ({e})")
PY
```

## Native CLI tools

```bash
strace --version 2>&1 | head -n1
ltrace -V 2>&1 | head -n1
r2 -version 2>/dev/null | head -n1
gdb --version 2>/dev/null | head -n1
# one_gadget is a Ruby gem
one_gadget --version 2>/dev/null || \
  ruby -e 'require "one_gadget"; puts OneGadget::VERSION' 2>/dev/null || \
  echo "one_gadget==NOT_INSTALLED"
```

## pwndbg inside GDB

```bash
gdb -q -ex 'pi import pwndbg; print("pwndbg: OK", pwndbg.__version__)' \
       -ex quit /dev/null 2>/dev/null
```

## pyghidra quick import check

```bash
python3 -c "import pyghidra; print('pyghidra: OK')" 2>&1
```

## Triton detailed check

```bash
python3 - <<'PY'
try:
    import triton
    ctx = triton.TritonContext(triton.ARCH.X86_64)
    print("triton: functional context created OK")
except Exception as e:
    print("triton: ERROR —", e)
PY
```

## Decision rules

- If a package is NOT_INSTALLED or NOT_IMPORTABLE, do not use its API in the session.
- If multiple tools overlap, prefer the one confirmed installed.
- Record the versions in the analysis output so the session is reproducible.
