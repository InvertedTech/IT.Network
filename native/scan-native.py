#!/usr/bin/env python3
"""Hardening scan for the shipped native assets (ELF, PE and Mach-O), standard library only.

Usage: scan-native.py DIR [DIR ...]

Scans every libhyperdht/libuv/hyperdht/uv binary below the given directories. Policy failures exit 1:
  ELF     no writable+executable segment, non-executable stack, RELRO, BIND_NOW (full RELRO), no TEXTREL,
          RPATH/RUNPATH only $ORIGIN
  PE      ASLR (DYNAMIC_BASE), DEP (NX_COMPAT), HIGH_ENTROPY_VA on 64-bit, no writable+executable section,
          Control Flow Guard (GUARD_CF and a CF-instrumented load configuration; owner decision 8.7)
  Mach-O  no writable+executable segment, no MH_ALLOW_STACK_EXECUTION, LC_RPATH only @loader_path/@executable_path
Informational (reported, never fails): stack protector and FORTIFY imports, Authenticode
signature presence, code signature presence.
"""
import hashlib
import os
import re
import struct
import sys

NAMES = re.compile(r'^(lib)?(hyperdht|uv)(\.so(\.\d+)*|\.dll|(\.\d+)?\.dylib)$')


class Result:
    def __init__(self, path):
        self.path = path
        self.failures = []
        self.info = []

    def check(self, ok, what):
        (self.info if ok else self.failures).append(('ok ' if ok else 'FAIL ') + what)

    def note(self, what):
        self.info.append('info ' + what)


def scan_elf(data, r):
    bits = {1: 32, 2: 64}[data[4]]
    end = {1: '<', 2: '>'}[data[5]]
    if bits == 64:
        phoff, = struct.unpack_from(end + 'Q', data, 0x20)
        phentsize, phnum = struct.unpack_from(end + 'HH', data, 0x36)
        shoff, = struct.unpack_from(end + 'Q', data, 0x28)
        shentsize, shnum = struct.unpack_from(end + 'HH', data, 0x3A)
    else:
        phoff, = struct.unpack_from(end + 'I', data, 0x1C)
        phentsize, phnum = struct.unpack_from(end + 'HH', data, 0x2A)
        shoff, = struct.unpack_from(end + 'I', data, 0x20)
        shentsize, shnum = struct.unpack_from(end + 'HH', data, 0x2E)
    loads, dynamic, stack, relro = [], None, None, False
    for i in range(phnum):
        o = phoff + i * phentsize
        if bits == 64:
            ptype, flags, off, vaddr, _, filesz = struct.unpack_from(end + 'IIQQQQ', data, o)
        else:
            ptype, off, vaddr, _, filesz, _, flags = struct.unpack_from(end + 'IIIIIII', data, o)
        if ptype == 1:
            loads.append((vaddr, off, filesz, flags))
        elif ptype == 2:
            dynamic = (off, filesz)
        elif ptype == 0x6474E551:
            stack = flags
        elif ptype == 0x6474E552:
            relro = True
    r.check(not any(f & 1 and f & 2 for *_, f in loads), 'no writable+executable PT_LOAD segment')
    r.check(stack is not None and not stack & 1, 'non-executable stack (PT_GNU_STACK without PF_X)')
    r.check(relro, 'RELRO (PT_GNU_RELRO)')
    entries = []
    if dynamic:
        size = 16 if bits == 64 else 8
        fmt = end + ('qQ' if bits == 64 else 'iI')
        for o in range(dynamic[0], dynamic[0] + dynamic[1], size):
            tag, val = struct.unpack_from(fmt, data, o)
            if tag == 0:
                break
            entries.append((tag, val))
    tags = dict(entries)
    bind_now = 24 in tags or tags.get(30, 0) & 0x8 or tags.get(0x6FFFFFFB, 0) & 0x1
    r.check(bool(bind_now), 'BIND_NOW (full RELRO)')
    r.check(22 not in tags and not tags.get(30, 0) & 0x4, 'no TEXTREL')

    def vaddr_to_off(v):
        for va, off, sz, _ in loads:
            if va <= v < va + sz:
                return v - va + off
        raise ValueError('address outside PT_LOAD')

    strtab = vaddr_to_off(tags[5]) if 5 in tags else None

    def dynstr(o):
        s = strtab + o
        return data[s:data.index(b'\0', s)].decode()

    for tag, name in ((15, 'RPATH'), (29, 'RUNPATH')):
        for t, v in entries:
            if t == tag:
                value = dynstr(v)
                r.check(all(p in ('$ORIGIN', '${ORIGIN}') for p in value.split(':')), f'{name} {value!r} only $ORIGIN')
    needed = [dynstr(v) for t, v in entries if t == 1]
    r.note('NEEDED ' + ', '.join(needed))
    imports = elf_undefined_symbols(data, bits, end, shoff, shentsize, shnum)
    r.note('stack protector import (__stack_chk_fail): ' + ('yes' if '__stack_chk_fail' in imports else 'no'))
    fortified = sorted(s for s in imports if s.startswith('__') and s.endswith('_chk') and s != '__stack_chk_fail')
    r.note(f'FORTIFY imports: {len(fortified)}' + (f' ({", ".join(fortified[:6])})' if fortified else ''))


def elf_undefined_symbols(data, bits, end, shoff, shentsize, shnum):
    sections = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if bits == 64:
            _, stype, _, _, off, size, link, _, _, entsize = struct.unpack_from(end + 'IIQQQQIIQQ', data, o)
        else:
            _, stype, _, _, off, size, link, _, _, entsize = struct.unpack_from(end + 'IIIIIIIIII', data, o)
        sections.append((stype, off, size, link, entsize))
    names = set()
    for stype, off, size, link, entsize in sections:
        if stype != 11 or not entsize:
            continue
        stroff = sections[link][1]
        for o in range(off + entsize, off + size, entsize):
            if bits == 64:
                name, _, _, shndx = struct.unpack_from(end + 'IBBH', data, o)
            else:
                name, = struct.unpack_from(end + 'I', data, o)
                shndx, = struct.unpack_from(end + 'H', data, o + 14)
            if shndx == 0 and name:
                s = stroff + name
                names.add(data[s:data.index(b'\0', s)].decode())
    return names


def scan_pe(data, r):
    pe, = struct.unpack_from('<I', data, 0x3C)
    if data[pe:pe + 4] != b'PE\0\0':
        raise ValueError('missing PE signature')
    machine, nsections = struct.unpack_from('<HH', data, pe + 4)
    optsize, = struct.unpack_from('<H', data, pe + 20)
    opt = pe + 24
    magic, = struct.unpack_from('<H', data, opt)
    is64 = magic == 0x20B
    dllchar, = struct.unpack_from('<H', data, opt + 70)
    r.check(bool(dllchar & 0x40), 'ASLR (DYNAMIC_BASE)')
    r.check(bool(dllchar & 0x100), 'DEP (NX_COMPAT)')
    if is64:
        r.check(bool(dllchar & 0x20), 'HIGH_ENTROPY_VA')
    dirs = opt + (112 if is64 else 96)
    _, cert_size = struct.unpack_from('<II', data, dirs + 4 * 8)
    r.note('Authenticode signature: ' + ('present' if cert_size else 'none'))
    sec = opt + optsize
    wx = []
    sections = []
    for i in range(nsections):
        o = sec + i * 40
        name = data[o:o + 8].rstrip(b'\0').decode(errors='replace')
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', data, o + 8)
        sections.append((va, max(vsize, rawsize), rawptr))
        chars, = struct.unpack_from('<I', data, o + 36)
        if chars & 0x80000000 and chars & 0x20000000:
            wx.append(name)
    r.check(not wx, 'no writable+executable section' + (f' ({", ".join(wx)})' if wx else ''))
    # Linking with /guard:cf sets GUARD_CF and fills the load configuration's CF function table. GuardFlags alone
    # proves nothing: the MSVC CRT objects are CF-instrumented even when the image is not linked with /guard:cf.
    # build-windows.ps1 checks that every hyperdht/libudx object is compiled with /guard:cf.
    load_rva, load_size = struct.unpack_from('<II', data, dirs + 10 * 8)
    guard_flags = guard_count = None
    count_at, flags_at = (0x88, 0x90) if is64 else (0x54, 0x58)
    for va, size, rawptr in sections:
        if load_rva and va <= load_rva < va + size:
            o = rawptr + load_rva - va
            declared, = struct.unpack_from('<I', data, o)
            if declared >= flags_at + 4 and load_size >= flags_at + 4:
                guard_count, = struct.unpack_from('<Q' if is64 else '<I', data, o + count_at)
                guard_flags, = struct.unpack_from('<I', data, o + flags_at)
            break
    r.check(bool(dllchar & 0x4000) and bool(guard_count) and bool(guard_flags and guard_flags & 0x100),
            f'Control Flow Guard (GUARD_CF {"set" if dllchar & 0x4000 else "not set"}, '
            f'{guard_count or 0} CF function table entries, GuardFlags 0x{guard_flags or 0:08x})')
    r.note(f'machine 0x{machine:04x}')


def scan_macho(data, r):
    magic, = struct.unpack_from('<I', data, 0)
    if magic != 0xFEEDFACF:
        raise ValueError('only thin 64-bit little-endian Mach-O is supported')
    _, _, _, ncmds, _, flags, _ = struct.unpack_from('<iiIIIII', data, 4)
    r.check(not flags & 0x20000, 'no MH_ALLOW_STACK_EXECUTION')
    o = 32
    wx, rpaths, signed = [], [], False
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', data, o)
        if cmd == 0x19:
            seg = data[o + 8:o + 24].rstrip(b'\0').decode()
            maxprot, initprot = struct.unpack_from('<ii', data, o + 56)
            if initprot & 2 and initprot & 4:
                wx.append(seg)
        elif cmd == 0x8000001C:
            stroff, = struct.unpack_from('<I', data, o + 8)
            rpaths.append(data[o + stroff:o + size].split(b'\0')[0].decode())
        elif cmd == 0x1D:
            signed = True
        o += size
    r.check(not wx, 'no writable+executable segment' + (f' ({", ".join(wx)})' if wx else ''))
    for p in rpaths:
        r.check(p.startswith(('@loader_path', '@executable_path')), f'LC_RPATH {p!r} relative to the image')
    r.note('code signature (LC_CODE_SIGNATURE): ' + ('present' if signed else 'none'))


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 64
    files = []
    for root in argv[1:]:
        for d, _, names in os.walk(root):
            files += [os.path.join(d, n) for n in names if NAMES.match(n) and not os.path.islink(os.path.join(d, n))]
    if not files:
        print('no native assets found', file=sys.stderr)
        return 1
    failed = 0
    for path in sorted(files):
        with open(path, 'rb') as f:
            data = f.read()
        r = Result(path)
        try:
            if data[:4] == b'\x7fELF':
                kind = 'ELF'
                scan_elf(data, r)
            elif data[:2] == b'MZ':
                kind = 'PE'
                scan_pe(data, r)
            else:
                kind = 'Mach-O'
                scan_macho(data, r)
        except (ValueError, KeyError, IndexError, struct.error) as e:
            r.failures.append(f'FAIL cannot parse: {e}')
            kind = '?'
        print(f'{path} [{kind}] sha256 {hashlib.sha256(data).hexdigest()}')
        for line in r.failures + r.info:
            print('  ' + line)
        failed += bool(r.failures)
    print(f'{len(files)} files scanned, {failed} with policy failures')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
