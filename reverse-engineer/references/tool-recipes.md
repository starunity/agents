# Tool Recipes

Minimal starter commands and scripts. Copy, adapt, and keep runs reproducible.
Confirm tools are installed via `version-checks.md` before using these.

---

## pyghidra

Deep static analysis using Ghidra's decompiler from Python.

```python
import pyghidra

with pyghidra.open_program("target.bin", analyze=True) as api:
    program = api.getCurrentProgram()
    fm = program.getFunctionManager()
    for f in list(fm.getFunctions(True))[:20]:
        print(hex(f.getEntryPoint().getOffset()), f.getName())
```

Decompile a specific function by address:

```python
with pyghidra.open_program("target.bin", analyze=True) as api:
    from ghidra.app.decompiler import DecompInterface
    program = api.getCurrentProgram()
    decomp = DecompInterface()
    decomp.openProgram(program)
    fm = program.getFunctionManager()
    addr = program.getAddressFactory().getAddress("0x401234")
    func = fm.getFunctionAt(addr)
    result = decomp.decompileFunction(func, 30, None)
    print(result.getDecompiledFunction().getC())
```

---

## r2pipe

Scriptable radare2 analysis.

```python
import json, r2pipe

r = r2pipe.open("target.bin")
r.cmd("aaa")                      # analyze all
funcs = r.cmdj("aflj") or []      # list functions as JSON
for f in funcs[:15]:
    print(hex(f["offset"]), f["name"])

xrefs = r.cmdj("axtj @ sym.main") or []
print(json.dumps(xrefs, indent=2))
```

---

## pwntools

Exploit-oriented interaction and automation.

```python
from pwn import *

context.binary = ELF("./chall", checksec=False)
context.log_level = "info"

io = process(context.binary.path)
print(io.recv(timeout=2))
io.sendline(b"input")
print(io.recv(timeout=2))
io.close()
```

Remote target:

```python
from pwn import *
io = remote("target.host", 1337)
```

ROP chain:

```python
from pwn import *
elf = ELF("./chall")
rop = ROP(elf)
rop.call(rop.find_gadget(["ret"]))   # stack alignment
rop.call(elf.plt["system"], [next(elf.search(b"/bin/sh\x00"))])
print(rop.dump())
```

---

## Z3

Direct constraint solving when you already know the equations.

```python
from z3 import *

x = BitVec("x", 32)
s = Solver()
s.add(x ^ 0x1337 == 0x41424344)
if s.check() == sat:
    print(s.model()[x])
```

Multiple variables:

```python
from z3 import *

a, b = BitVecs("a b", 8)
s = Solver()
s.add(a + b == 0x42)
s.add(a - b == 0x10)
if s.check() == sat:
    m = s.model()
    print(hex(m[a].as_long()), hex(m[b].as_long()))
```

---

## Capstone

Raw byte disassembly.

```python
from capstone import *

code = bytes.fromhex("554889e5b82a0000005dc3")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
for insn in md.disasm(code, 0x401000):
    print(f"{insn.address:#x}  {insn.mnemonic:<8} {insn.op_str}")
```

Disassemble from a binary file:

```python
from capstone import *

with open("target.bin", "rb") as f:
    f.seek(0x1000)          # file offset of .text
    code = f.read(0x200)

md = Cs(CS_ARCH_X86, CS_MODE_64)
for insn in md.disasm(code, 0x401000):
    print(f"{insn.address:#x}  {insn.mnemonic} {insn.op_str}")
```

---

## Keystone

Assembling short patches. Package name on PyPI: `keystone-engine`.

```python
from keystone import *

ks = Ks(KS_ARCH_X86, KS_MODE_64)
asm = "xor eax, eax; nop; ret"
encoding, count = ks.asm(asm)
print(f"{count} insns: {bytes(encoding).hex()}")
```

---

## Unicorn

Lightweight emulation of a code slice.

```python
from unicorn import *
from unicorn.x86_const import *

CODE  = bytes.fromhex("4831c0c3")   # xor rax, rax; ret
BASE  = 0x1000000
STACK = BASE + 0x800

mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(BASE, 0x2000)
mu.mem_write(BASE, CODE)
mu.reg_write(UC_X86_REG_RSP, STACK)
mu.emu_start(BASE, BASE + len(CODE))
print(f"rax = {mu.reg_read(UC_X86_REG_RAX):#x}")
```

Hook on every instruction:

```python
def hook_code(uc, addr, size, user):
    print(f"  >> {addr:#x}  size={size}")

mu.hook_add(UC_HOOK_CODE, hook_code)
mu.emu_start(BASE, BASE + len(CODE))
```

---

## angr

Path exploration and symbolic execution.

```python
import angr

proj = angr.Project("./chall", auto_load_libs=False)
state = proj.factory.entry_state(
    args=["./chall"],
    add_options={angr.options.LAZY_SOLVES},
)
simgr = proj.factory.simgr(state)
simgr.explore(find=0x401234, avoid=0x401111)

if simgr.found:
    sol = simgr.found[0]
    print("stdin:", sol.posix.dumps(0))
```

---

## LIEF

Parse, inspect, and patch binary metadata.

```python
import lief

binary = lief.parse("target.bin")
print("format :", binary.format)
print("entry  :", hex(binary.entrypoint))
for s in binary.sections[:10]:
    print(f"  {s.name:<16} va={hex(s.virtual_address)} size={hex(s.size)}")
for sym in list(binary.imported_symbols)[:10]:
    print("  import:", sym.name)
```

Patch a byte in a section:

```python
import lief

binary = lief.parse("target.bin")
text = binary.get_section(".text")
content = list(text.content)
content[0x10] = 0x90   # NOP at .text+0x10
text.content = content
binary.write("target_patched.bin")
```

---

## Triton

Instruction-level symbolic semantics.

```python
from triton import TritonContext, ARCH, Instruction

ctx = TritonContext(ARCH.X86_64)
ctx.setConcreteRegisterValue(ctx.registers.rax, 0x1337)

inst = Instruction(b"\x48\x31\xc0")   # xor rax, rax
ctx.processing(inst)

print(inst)
print("rax =", hex(ctx.getConcreteRegisterValue(ctx.registers.rax)))
```

---

## one_gadget

Libc one-shot shell gadget search. Run after identifying the libc version.

```bash
one_gadget /path/to/libc.so.6
# With base address offset
one_gadget --base-address 0x7f1234560000 /path/to/libc.so.6
```

---

## pwndbg (inside GDB)

```bash
gdb -q ./chall
```

Useful commands once inside:

```
checksec
start
vmmap
heap
telescope $rsp 20
nearpc
got
plt
search -s "/bin/sh"
cyclic 200
cyclic -l <value>
```

---

## strace

Syscall-level tracing.

```bash
# Basic
strace -f -tt -s 256 ./target arg1

# Save to file, show call counts
strace -f -tt -s 256 -o strace.log -c ./target

# Filter to specific syscalls
strace -e trace=openat,read,write,execve ./target
```

Use strace for: file I/O, network, process creation, seccomp/sandbox clues.

---

## ltrace

Dynamic library call tracing.

```bash
# Basic
ltrace -f -tt -s 128 ./target

# Save to file
ltrace -f -tt -s 128 -o ltrace.log ./target

# Filter to specific functions
ltrace -e strcmp+memcmp+strncmp ./target
```

Use ltrace for: libc allocators, string functions, crypto APIs, shared-library usage.

---

## Choosing strace vs ltrace

| Question | Tool |
|----------|------|
| What files/sockets does it open? | strace |
| What libc functions does it call? | ltrace |
| Is it forking or exec-ing? | strace |
| How does it handle strings or buffers? | ltrace |
| Does it use seccomp? | strace |
| What allocator pattern does it use? | ltrace |
