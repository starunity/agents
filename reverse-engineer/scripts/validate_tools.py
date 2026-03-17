#!/usr/bin/env python3
"""
validate_tools.py — Functional validation for the reverse-engineering toolchain.

Each check goes beyond import: it exercises the core API with a known input
and verifies the expected output. Run this before starting any RE session.

Usage:
    python3 validate_tools.py          # run all checks
    python3 validate_tools.py capstone z3  # run named checks only
"""

import sys
import textwrap
import traceback

PASS  = "\033[32mPASS\033[0m"
FAIL  = "\033[31mFAIL\033[0m"
SKIP  = "\033[33mSKIP\033[0m"

results: list[tuple[str, str, str]] = []  # (name, status, detail)


def check(name: str):
    """Decorator: registers a check function."""
    def decorator(fn):
        CHECKS[name] = fn
        return fn
    return decorator


CHECKS: dict[str, callable] = {}


# ---------------------------------------------------------------------------
# Python package checks
# ---------------------------------------------------------------------------

@check("capstone")
def _capstone():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    # xor rax, rax; ret
    code = bytes.fromhex("4831c0c3")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    insns = list(md.disasm(code, 0x1000))
    assert len(insns) == 2, f"expected 2 insns, got {len(insns)}"
    assert insns[0].mnemonic == "xor", f"unexpected mnemonic: {insns[0].mnemonic}"
    return f"{len(insns)} insns decoded"


@check("keystone")
def _keystone():
    # The assembler bindings ship as 'keystone-engine' on PyPI.
    try:
        from keystone import Ks, KS_ARCH_X86, KS_MODE_64
    except ImportError:
        raise AssertionError(
            "keystone import failed — install 'keystone-engine'"
        )
    if not callable(getattr(Ks, "__init__", None)):
        raise AssertionError(
            "keystone.Ks not found — install 'keystone-engine'"
        )
    ks = Ks(KS_ARCH_X86, KS_MODE_64)
    encoding, count = ks.asm("xor rax, rax; ret")
    assert count == 2, f"expected 2 insns, got {count}"
    assert bytes(encoding) == bytes.fromhex("4831c0c3"), f"unexpected encoding: {bytes(encoding).hex()}"
    return f"{count} insns assembled"


@check("unicorn")
def _unicorn():
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RSP

    code = bytes.fromhex("4831c0c3")  # xor rax, rax; ret
    base = 0x1000000
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(base, 0x1000)
    mu.mem_write(base, code)
    mu.reg_write(UC_X86_REG_RAX, 0xdeadbeef)
    mu.reg_write(UC_X86_REG_RSP, base + 0x800)
    mu.mem_write(base + 0x800, b"\x00" * 8)  # fake return addr
    mu.emu_start(base, base + len(code) - 1)  # stop before ret
    rax = mu.reg_read(UC_X86_REG_RAX)
    assert rax == 0, f"expected rax=0, got {rax:#x}"
    return "xor rax,rax → rax=0"


@check("z3")
def _z3():
    from z3 import BitVec, Solver, sat
    x = BitVec("x", 32)
    s = Solver()
    s.add(x ^ 0x1337 == 0x41424344)
    result = s.check()
    assert result == sat, f"expected sat, got {result}"
    val = s.model()[x].as_long()
    assert val ^ 0x1337 == 0x41424344, f"solution does not satisfy constraint"
    return f"x = {val:#010x}"


@check("pwntools")
def _pwntools():
    import warnings
    warnings.filterwarnings("ignore")
    from pwn import ELF, context
    context.log_level = "error"
    # Parse the ELF of the Python interpreter itself — always present
    elf = ELF(sys.executable, checksec=False)
    assert elf.arch in ("amd64", "i386", "aarch64", "arm"), f"unexpected arch: {elf.arch}"
    return f"parsed {sys.executable} ({elf.arch})"


@check("r2pipe")
def _r2pipe():
    import r2pipe
    r = r2pipe.open(sys.executable, flags=["-2"])  # -2 = silence stderr
    info = r.cmdj("ij")
    r.quit()
    assert info and "bin" in info, "no bin info in r2 output"
    arch = info["bin"].get("arch", "?")
    return f"r2 parsed {arch} binary"


@check("lief")
def _lief():
    import lief
    binary = lief.parse(sys.executable)
    assert binary is not None, "lief.parse returned None"
    ep = binary.entrypoint
    assert ep > 0, f"unexpected entrypoint: {ep}"
    return f"entrypoint={ep:#x}, sections={len(list(binary.sections))}"


@check("angr")
def _angr():
    import angr
    proj = angr.Project(sys.executable, auto_load_libs=False,
                        load_options={"perform_relocations": False})
    assert proj.arch is not None, "no arch detected"
    state = proj.factory.blank_state(addr=proj.entry)
    assert state is not None
    return f"arch={proj.arch.name}, entry={proj.entry:#x}"


@check("z3-solver-pkg")
def _z3_pkg():
    """Check importlib.metadata entry for z3-solver."""
    from importlib.metadata import version, PackageNotFoundError
    try:
        v = version("z3-solver")
        return f"z3-solver=={v}"
    except PackageNotFoundError:
        # z3 may be installed without the metadata package
        import z3
        return f"z3 import OK (no metadata entry)"


@check("triton")
def _triton():
    from triton import TritonContext, ARCH, Instruction
    ctx = TritonContext(ARCH.X86_64)
    # xor rax, rax
    inst = Instruction(b"\x48\x31\xc0")
    ctx.setConcreteRegisterValue(ctx.registers.rax, 0xdeadbeef)
    ctx.processing(inst)
    rax = ctx.getConcreteRegisterValue(ctx.registers.rax)
    assert rax == 0, f"expected rax=0, got {rax:#x}"
    ver = getattr(triton, "__version__", getattr(triton, "VERSION", "unknown"))
    return f"version={ver}, xor rax,rax → rax=0"


@check("pyghidra")
def _pyghidra():
    import pyghidra
    # Only verify import and that the launcher attribute is present;
    # actually opening a program requires a running Ghidra install.
    assert hasattr(pyghidra, "open_program"), "open_program not found"
    ver = getattr(pyghidra, "__version__", "unknown")
    return f"version={ver} (import OK; full test requires Ghidra JVM)"


# ---------------------------------------------------------------------------
# Native CLI tool checks
# ---------------------------------------------------------------------------

def _run(cmd: str) -> tuple[int, str]:
    import subprocess
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)
    return r.returncode, (r.stdout + r.stderr).strip()


@check("strace")
def _strace():
    rc, out = _run("strace --version 2>&1 | head -n1")
    assert rc == 0 and out, "strace not found or version check failed"
    return out


@check("ltrace")
def _ltrace():
    rc, out = _run("ltrace -V 2>&1 | head -n1")
    # ltrace may exit non-zero on --version depending on build
    assert out, "ltrace not found or produced no output"
    return out


@check("radare2")
def _radare2():
    rc, out = _run("r2 -version 2>&1 | head -n1")
    assert rc == 0 and out, "radare2 not found"
    return out


@check("gdb")
def _gdb():
    rc, out = _run("gdb --version 2>&1 | head -n1")
    assert rc == 0 and out, "gdb not found"
    return out


@check("pwndbg")
def _pwndbg():
    rc, out = _run(
        "gdb -q -ex 'pi import pwndbg; print(\"pwndbg:\", pwndbg.__version__)' "
        "-ex quit /dev/null 2>/dev/null"
    )
    assert "pwndbg:" in out, f"pwndbg not loaded in gdb: {out!r}"
    return out.strip()


@check("one_gadget")
def _one_gadget():
    rc, out = _run("one_gadget --version 2>/dev/null")
    if rc == 0 and out:
        return out.strip()
    rc2, out2 = _run("ruby -e 'require \"one_gadget\"; puts OneGadget::VERSION' 2>/dev/null")
    if rc2 == 0 and out2:
        return f"ruby gem version={out2.strip()}"
    raise AssertionError("one_gadget not found via CLI or Ruby gem path")


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_checks(names: list[str]) -> int:
    """Run the specified checks. Returns exit code (0 = all pass)."""
    width = max(len(n) for n in names) + 2
    failures = 0

    for name in names:
        fn = CHECKS.get(name)
        if fn is None:
            results.append((name, SKIP, "no check defined"))
            print(f"  {name:<{width}} {SKIP}  no check defined")
            continue
        try:
            detail = fn()
            results.append((name, PASS, detail or ""))
            print(f"  {name:<{width}} {PASS}  {detail or ''}")
        except Exception as exc:
            tb = traceback.format_exc().strip().splitlines()[-1]
            results.append((name, FAIL, tb))
            print(f"  {name:<{width}} {FAIL}  {tb}")
            failures += 1

    return failures


def print_summary():
    total  = len(results)
    passed = sum(1 for _, s, _ in results if "PASS" in s)
    failed = sum(1 for _, s, _ in results if "FAIL" in s)
    skipped= total - passed - failed
    print()
    print(f"Results: {passed}/{total} passed", end="")
    if failed:
        print(f"  \033[31m{failed} failed\033[0m", end="")
    if skipped:
        print(f"  {skipped} skipped", end="")
    print()


if __name__ == "__main__":
    requested = sys.argv[1:] if len(sys.argv) > 1 else list(CHECKS)

    unknown = [n for n in requested if n not in CHECKS]
    if unknown:
        print(f"Unknown checks: {', '.join(unknown)}")
        print(f"Available: {', '.join(CHECKS)}")
        sys.exit(1)

    print(f"Running {len(requested)} check(s)...\n")
    failures = run_checks(requested)
    print_summary()
    sys.exit(0 if failures == 0 else 1)
