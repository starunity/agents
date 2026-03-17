# RE Workflows

End-to-end playbooks. Use when a single command is not enough.
For individual tool commands see `tool-recipes.md`.

---

## 1. Native binary triage

Goal: understand what you have before choosing deeper tools.

```bash
# Identity and format
file target.bin
sha256sum target.bin

# Strings (adjust min length as needed)
strings -a -n 6 target.bin | head -n 100

# ELF headers, sections, segments
readelf -hW  target.bin 2>/dev/null
readelf -SW  target.bin 2>/dev/null
readelf -lW  target.bin 2>/dev/null
readelf -dW  target.bin 2>/dev/null   # dynamic section / imports

# Quick disassembly of entry region
objdump -d target.bin | head -n 150

# Protection flags
checksec --file=target.bin 2>/dev/null || \
  python3 -c "from pwn import ELF; ELF('target.bin')"
```

Decision after triage:
- Packed or obfuscated? → use `strace`/`ltrace` to let it unpack itself at runtime, then dump.
- Stripped? → use pyghidra or r2pipe for auto-analysis.
- Clear logic visible? → go straight to static analysis lane.

---

## 2. Static analysis lane

Goal: understand code logic without running the binary.

1. Confirm `pyghidra` or `r2pipe` installed (`version-checks.md`).
2. Run auto-analysis:
   - pyghidra: `open_program("target.bin", analyze=True)` then query functions.
   - r2pipe: `r.cmd("aaa")` then `r.cmdj("aflj")`.
3. Find entry points, interesting functions, and cross-references.
4. If you need the decompiled C, use pyghidra's `DecompInterface`.
5. Record: function names, addresses, call graph, and key data references.

---

## 3. Dynamic tracing session

Goal: observe real runtime behavior.

```bash
# Library calls first (lighter)
ltrace -f -tt -s 128 -o ltrace.log ./target 2>&1
grep -i "strcmp\|memcmp\|strncmp\|strcpy\|malloc\|free" ltrace.log | head -n 40

# Syscall calls for file/network/process
strace -f -tt -s 256 -o strace.log ./target 2>&1
grep -i "open\|read\|write\|execve\|connect\|mmap" strace.log | head -n 40
```

If behavior is conditional on input:
- Provide structured input via stdin or argv.
- Use `pwntools` `process()` to automate interaction.

---

## 4. Debugger-driven inspection (pwndbg)

Goal: examine memory, registers, and control flow at specific points.

```bash
gdb -q ./target
```

Typical session sequence:

```
checksec                         # confirm protections
start                            # break at entry
b *0x401234                      # break at address of interest
r                                # run
telescope $rsp 20                # view stack
info registers                   # all regs
x/20xb $rdi                      # inspect buffer
nearpc                           # disasm around rip
got                              # check GOT entries
heap                             # heap layout (if malloc used)
```

---

## 5. Crackme / CTF password check

Goal: recover a secret or input that satisfies a check.

1. Find the input function (`scanf`, `fgets`, `read`, or custom).
2. Find the comparison (`strcmp`, `memcmp`, custom loop).
3. Break on the comparison in pwndbg; inspect both buffers.
4. If the check is simple: read the expected value directly from memory or the binary.
5. If the check has many branches or transforms: escalate to angr or Z3 (see §6).
6. Always return the minimal evidence path: where the check is, what it compares, and how you found the answer.

---

## 6. Symbolic execution escalation

Escalate to angr, Triton, or Z3 only when:
- Manual reasoning would require tracing many branches.
- The state space is bounded (finite loops, no unbounded I/O).
- You have already isolated the relevant function or predicate via triage.

Before escalating, write down:
- Target function or address.
- Known concrete inputs.
- Success address / condition.
- Failure / avoid addresses.

angr template:

```python
import angr
proj = angr.Project("./chall", auto_load_libs=False)
state = proj.factory.entry_state(args=["./chall"])
simgr = proj.factory.simgr(state)
simgr.explore(find=SUCCESS_ADDR, avoid=FAIL_ADDR)
if simgr.found:
    print(simgr.found[0].posix.dumps(0))
```

Z3 template (when constraints are already known):

```python
from z3 import *
x = BitVec("x", 32)
s = Solver()
s.add(...)   # add constraints derived from static analysis
if s.check() == sat:
    print(s.model())
```

---

## 7. Patch and verify

Goal: modify a check, bypass a branch, or change a constant.

1. Confirm the exact offset in the binary (section base + file offset).
2. Assemble the replacement bytes with Keystone.
3. Apply the patch to a copy of the binary using LIEF or `dd`.
4. Re-run triage on the patched binary to confirm structure is intact.
5. Test the patch with `strace`/`ltrace` or pwndbg.
6. Record: original bytes, patched bytes, file offset, and VA.

```python
from keystone import *
ks = Ks(KS_ARCH_X86, KS_MODE_64)
nop_slide, _ = ks.asm("nop" * N)
print(bytes(nop_slide).hex())
```

```python
import lief
binary = lief.parse("target.bin")
# overwrite bytes at VA
section = binary.get_section(".text")
off = TARGET_VA - section.virtual_address
content = list(section.content)
content[off:off+len(patch)] = patch
section.content = content
binary.write("target_patched.bin")
```

---

## 8. Exploit-oriented review

Goal: identify exploitable primitives (buffer overflow, format string, UAF, etc.).

Checklist:
- `checksec` — NX, PIE, canary, RELRO, FORTIFY.
- Identify dangerous functions: `gets`, `strcpy`, `sprintf`, `scanf %s`, `read` without bound.
- Map the overflow/primitive to the stack layout with pwndbg `telescope`.
- Find `system`, `execve`, or `one_gadget` candidates.
- Build a minimal PoC with pwntools before elaborating.

```bash
one_gadget /path/to/libc.so.6
```

```python
from pwn import *
elf  = ELF("./chall")
libc = ELF("/path/to/libc.so.6")
rop  = ROP(elf)
# build ROP chain after leak
```

Return: vulnerability class, offset to control, available gadgets, and minimal PoC.
