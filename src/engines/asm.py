# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Louis
# Désassemble / assemble avec capstone et keystone. Entrée : JSON sur stdin. Sortie : JSON sur stdout.
import sys, json

def arch_of(name):
    n = (name or '').lower()
    if 'x86-64' in n or 'amd64' in n: return 'x86', 64
    if n.startswith('x86'): return 'x86', 32
    if 'aarch64' in n or 'arm64' in n: return 'arm64', 0
    if 'thumb' in n: return 'thumb', 0
    if 'arm' in n: return 'arm', 0
    return None, 0

def main():
    q = json.load(sys.stdin)
    a, bits = arch_of(q.get('arch'))
    if not a:
        print(json.dumps({'error': 'Architecture non prise en charge pour l’édition de code : ' + str(q.get('arch'))})); return
    import capstone, keystone
    C = capstone; K = keystone
    cs_arch, cs_mode = {'x86': (C.CS_ARCH_X86, C.CS_MODE_64 if bits == 64 else C.CS_MODE_32), 'arm64': (C.CS_ARCH_ARM64, C.CS_MODE_ARM), 'arm': (C.CS_ARCH_ARM, C.CS_MODE_ARM), 'thumb': (C.CS_ARCH_ARM, C.CS_MODE_THUMB)}[a]
    ks_arch, ks_mode = {'x86': (K.KS_ARCH_X86, K.KS_MODE_64 if bits == 64 else K.KS_MODE_32), 'arm64': (K.KS_ARCH_ARM64, K.KS_MODE_LITTLE_ENDIAN), 'arm': (K.KS_ARCH_ARM, K.KS_MODE_ARM), 'thumb': (K.KS_ARCH_ARM, K.KS_MODE_THUMB)}[a]
    nop = {'x86': '90', 'arm64': '1f2003d5', 'arm': '00f020e3', 'thumb': '00bf'}[a]
    addr = int(q.get('addr', 0))
    if q['op'] == 'disasm':
        md = C.Cs(cs_arch, cs_mode)
        raw = bytes.fromhex(q['hex']); out = []; used = 0
        limit = int(q.get('length', len(raw)))
        for i in md.disasm(raw, addr):
            if used >= limit: break
            out.append({'addr': i.address, 'size': i.size, 'text': (i.mnemonic + ' ' + i.op_str).strip(), 'bytes': i.bytes.hex()})
            used += i.size
            m = i.mnemonic
            if q.get('stop_ret') and (m.startswith('ret') or (m == 'bx' and 'lr' in i.op_str) or (m in ('pop', 'ldm') and 'pc' in i.op_str)): break
        print(json.dumps({'lines': out, 'used': used, 'nop': nop}))
    else:
        try:
            ks = K.Ks(ks_arch, ks_mode)
            enc, n = ks.asm(q['text'], addr)
            print(json.dumps({'hex': bytes(enc or []).hex(), 'count': n, 'nop': nop}))
        except K.KsError as e:
            print(json.dumps({'error': 'Assembleur : ' + str(e)}))

main()
