#!/usr/bin/env python3
"""Download the latest TIDAL desktop release and extract its embedded TLS
certificate and private key as cert.pem + key.pem.

Usage:
    python extract_tidal_bundle.py
    python extract_tidal_bundle.py --exe path\\to\\tidal_connect_application.exe
"""

import argparse
import base64
import hashlib
import re
import struct
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

import pefile
from asn1crypto import cms
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM
from cryptography import x509
from cryptography.hazmat.primitives import padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UcError, UC_PROT_ALL
from unicorn.x86_const import (
    UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EBX,
    UC_X86_REG_ECX, UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI,
    UC_X86_REG_EBP,
)

RELEASES_URL = (
    "https://download.tidal.com/desktop/windows/"
    "RELEASES?id=TIDAL&localVersion=2.48.0&arch=amd64"
)
EXE_NAME = "tidal_connect_application.exe"

XOR_LOOP_RE = re.compile(
    rb"\x0f\xb6[\x84\x8c\x94]\x04...."
    rb"\x8b\x94\x24...."
    rb"\x01\xc2\x31\xca"
    rb"\x88[\x84\x8c\x94]\x04...."
    rb"\x83\xc0\x01\x3d(....)\x75.",
    re.S,
)
SUB_LOOP_RE = re.compile(
    rb"\x0f\xb6[\x84\x8c\x94]\x04...."
    rb"\x83[\xea\xe8]."
    rb"\x88[\x84\x8c\x94]\x04...."
    rb"\x83\xc0\x01\x3d(....)\x75.",
    re.S,
)
PROLOGUE_RE = re.compile(rb"\x55\xb8....\x57\x56\x53\xe8....", re.S)
CALL_SITE_RE = re.compile(
    rb"\xe8(....)"
    rb"(?:"
    rb"\xc7(?:\x04\x24|\x44\x24.|\x84\x24....)\x48\x00\x00\x00"
    rb"|\x6a\x48"
    rb")"
    rb"\xe8....",
    re.S,
)
GUARD_RE = re.compile(rb"\x80\x3d(....)\x00", re.S)
PEM_BLOCK_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)

PRIVATE_KEY_LABELS = ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY")

STACK_BASE = 0x20000000
STACK_SIZE = 0x200000
SENTINEL = 0x30000000
MAX_INSTRUCTIONS = 50_000_000


class PeImage:
    def __init__(self, path):
        pe = pefile.PE(str(path), fast_load=True)
        try:
            self.base = pe.OPTIONAL_HEADER.ImageBase
            self.size = pe.OPTIONAL_HEADER.SizeOfImage
            self.image = pe.get_memory_mapped_image(max_virtual_address=self.size)
            text = next((s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"), None)
            if text is None:
                raise RuntimeError(".text section not found")
            self.text_va = self.base + text.VirtualAddress
            self.text_data = text.get_data()
        finally:
            pe.close()
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self.md.detail = True
        self._pop_cache = {}

    def _calls(self, func_start, max_len=0x60000):
        off = func_start - self.text_va
        calls = []
        for insn in self.md.disasm(self.text_data[off : off + max_len], func_start):
            if insn.mnemonic in ("ret", "retn", "retf"):
                break
            if insn.mnemonic == "call" and insn.operands and insn.operands[0].type == X86_OP_IMM:
                calls.append(insn.operands[0].imm)
        return calls

    def _ret_pop(self, func_addr, max_len=0x4000):
        if func_addr in self._pop_cache:
            return self._pop_cache[func_addr]
        off = func_addr - self.text_va
        pop = 0
        for insn in self.md.disasm(self.text_data[off : off + max_len], func_addr):
            if insn.mnemonic in ("ret", "retn", "retf"):
                if insn.operands and insn.operands[0].type == X86_OP_IMM:
                    pop = insn.operands[0].imm
                break
        self._pop_cache[func_addr] = pop
        return pop

    def _guard_patches(self, func_start, window=0x40):
        off = func_start - self.text_va
        return {
            struct.unpack("<I", m.group(1))[0]: 1
            for m in GUARD_RE.finditer(self.text_data[off : off + window])
        }

    def _call_pattern_targets(self):
        targets = []
        for m in CALL_SITE_RE.finditer(self.text_data):
            call_va = self.text_va + m.start()
            target = call_va + 5 + struct.unpack("<i", m.group(1))[0]
            if self.text_va <= target < self.text_va + len(self.text_data) and target not in targets:
                targets.append(target)
        return targets

    def _loop_pattern_targets(self):
        loops = sorted(
            self.text_va + m.start()
            for regex in (XOR_LOOP_RE, SUB_LOOP_RE)
            for m in regex.finditer(self.text_data)
        )
        prologues = [self.text_va + m.start() for m in PROLOGUE_RE.finditer(self.text_data)]
        owners = []
        for loop in loops:
            owner = None
            for pro in prologues:
                if pro > loop:
                    break
                owner = pro
            if owner is not None and owner not in owners:
                owners.append(owner)
        return owners

    def discover_functions(self):
        funcs = []
        for target in self._call_pattern_targets() + self._loop_pattern_targets():
            if target not in funcs:
                funcs.append(target)
        return funcs

    def emulate(self, func_start, assign_target, call_targets, patches):
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        map_size = (self.size + 0xFFF) & ~0xFFF
        uc.mem_map(self.base, map_size, UC_PROT_ALL)
        uc.mem_write(self.base, self.image)
        for va, value in patches.items():
            if self.base <= va < self.base + map_size:
                uc.mem_write(va, bytes([value]))
        uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        stack = STACK_BASE + STACK_SIZE - 0x100 - 4
        uc.mem_write(stack, struct.pack("<I", SENTINEL))
        uc.reg_write(UC_X86_REG_ESP, stack)
        uc.reg_write(UC_X86_REG_EIP, func_start)
        for reg in (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
                    UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP):
            uc.reg_write(reg, 0)

        captured = []

        def on_call(uc_, address, size, user_data):
            esp = uc_.reg_read(UC_X86_REG_ESP)
            if address == assign_target:
                arg = struct.unpack("<I", uc_.mem_read(esp + 4, 4))[0]
                captured.append(read_cstr(uc_, arg))
            ret = struct.unpack("<I", uc_.mem_read(esp, 4))[0]
            uc_.reg_write(UC_X86_REG_ESP, esp + 4 + call_targets[address])
            uc_.reg_write(UC_X86_REG_EIP, ret)

        for target in call_targets:
            uc.hook_add(UC_HOOK_CODE, on_call, begin=target, end=target)

        try:
            uc.emu_start(func_start, SENTINEL, timeout=10_000_000, count=MAX_INSTRUCTIONS)
        except UcError:
            pass
        return captured

    def decode_function(self, func_start):
        calls = self._calls(func_start)
        if not calls:
            return []
        counts = Counter(calls)
        call_targets = {target: self._ret_pop(target) for target in counts}
        assign_cands = sorted(
            call_targets, key=lambda t: (call_targets[t] != 4, -counts[t])
        )
        patches = self._guard_patches(func_start)
        for assign_target in assign_cands:
            captured = self.emulate(func_start, assign_target, call_targets, patches)
            joined = b"".join(captured)
            if b"smime.p7m" in joined or b"MIME-Version" in joined or parse_pem_blocks(joined):
                return captured
        return []


def read_cstr(uc, address, limit=200_000):
    out = bytearray()
    while len(out) < limit:
        try:
            chunk = bytes(uc.mem_read(address + len(out), 256))
        except UcError:
            break
        end = chunk.find(b"\0")
        if end != -1:
            out += chunk[:end]
            break
        out += chunk
    return bytes(out)


def _open(url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": "tidal-bundle-extractor/1.0"})
    return urllib.request.urlopen(req, timeout=timeout)


def fetch(url, timeout=60):
    with _open(url, timeout) as resp:
        return resp.read()


def parse_latest_package(body):
    entries = [line.split() for line in body.decode("utf-8-sig").splitlines()]
    entries = [e for e in entries if len(e) >= 3]
    if not entries:
        raise RuntimeError("empty RELEASES response")
    full = [e for e in entries if e[1].lower().endswith("-full.nupkg")]
    sha1, name, size = (full or entries)[-1]
    return name, sha1, int(size)


def download_package(releases_url, dest_dir):
    name, sha1, size = parse_latest_package(fetch(releases_url))
    base = releases_url.split("?", 1)[0].rsplit("/", 1)[0] + "/"
    url = urllib.parse.urljoin(base, name)
    path = dest_dir / name
    print("[*] downloading %s (%d bytes)" % (url, size))
    digest = hashlib.sha1()
    got = 0
    with _open(url, 120) as resp, path.open("wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
            digest.update(chunk)
            got += len(chunk)
    if got != size or digest.hexdigest().upper() != sha1.upper():
        raise RuntimeError("download verification failed for %s" % name)
    print("[+] downloaded %s" % path)
    return path


def extract_exe_from_nupkg(nupkg_path, out_dir):
    with zipfile.ZipFile(nupkg_path) as zf:
        members = [n for n in zf.namelist() if n.lower().endswith(EXE_NAME)]
        if not members:
            raise RuntimeError("%s not found in %s" % (EXE_NAME, nupkg_path))
        member = min(members, key=len)
        data = zf.read(member)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / EXE_NAME
    out_path.write_bytes(data)
    print("[+] extracted %s (%d bytes)" % (out_path, len(data)))
    return out_path


def parse_pem_blocks(data):
    blocks = []
    for m in PEM_BLOCK_RE.finditer(data):
        label = m.group(1).decode("ascii").strip()
        pem = m.group(0).replace(b"\r", b"")
        if not pem.endswith(b"\n"):
            pem += b"\n"
        blocks.append((label, pem))
    return blocks


def load_key(pem):
    return serialization.load_pem_private_key(pem, password=None)


def load_cert(pem):
    return x509.load_pem_x509_certificate(pem)


def key_matches_cert(key_pem, cert_pem):
    try:
        return load_key(key_pem).public_key().public_numbers() == \
            load_cert(cert_pem).public_key().public_numbers()
    except Exception:
        return False


def find_recipient_credentials(blobs):
    keys = []
    certs = []
    for blob in blobs:
        for label, pem in parse_pem_blocks(blob):
            if label in PRIVATE_KEY_LABELS:
                if pem not in keys:
                    keys.append(pem)
            elif label == "CERTIFICATE" and pem not in certs:
                certs.append(pem)
    for key_pem in keys:
        for cert_pem in certs:
            if key_matches_cert(key_pem, cert_pem):
                return key_pem, cert_pem
    raise RuntimeError("no matching recipient key/cert pair found")


def decrypt_enveloped(bundle, key_pem):
    parts = re.split(rb"\r?\n\r?\n", bundle, maxsplit=1)
    body = parts[1] if len(parts) == 2 else bundle
    der = base64.b64decode(re.sub(rb"\s+", b"", body))
    info = cms.ContentInfo.load(der)
    if info["content_type"].native != "enveloped_data":
        raise RuntimeError("unexpected CMS content type: %s" % info["content_type"].native)
    enveloped = info["content"]
    eci = enveloped["encrypted_content_info"]
    alg = eci["content_encryption_algorithm"]
    alg_name = alg["algorithm"].native
    if not alg_name.startswith("aes"):
        raise RuntimeError("unsupported CMS cipher: %s" % alg_name)
    ktri = next(ri.chosen for ri in enveloped["recipient_infos"] if ri.name == "ktri")
    cek = load_key(key_pem).decrypt(ktri["encrypted_key"].native, padding.PKCS1v15())
    decryptor = Cipher(algorithms.AES(cek), modes.CBC(alg["parameters"].native)).decryptor()
    padded = decryptor.update(eci["encrypted_content"].native) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(algorithms.AES.block_size).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def choose_out_dir(value):
    if value:
        out = Path(value).expanduser()
    else:
        try:
            import tkinter
            from tkinter import filedialog
            root = tkinter.Tk()
            root.withdraw()
            try:
                chosen = filedialog.askdirectory(title="Choose folder for cert.pem and key.pem")
            finally:
                root.destroy()
            out = Path(chosen) if chosen else None
        except Exception:
            try:
                answer = input("Folder for cert.pem and key.pem: ").strip()
            except EOFError:
                answer = ""
            out = Path(answer).expanduser() if answer else None
    if out is None:
        return None
    out.mkdir(parents=True, exist_ok=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", help="Use a local %s instead of downloading" % EXE_NAME)
    parser.add_argument("--out", help="Output folder (default: ask with a folder picker)")
    args = parser.parse_args()

    out_dir = choose_out_dir(args.out)
    if out_dir is None:
        print("[-] no output folder selected", file=sys.stderr)
        return 1

    if args.exe:
        exe_path = Path(args.exe)
        print("[*] using local exe %s" % exe_path)
        img = PeImage(exe_path)
    else:
        with tempfile.TemporaryDirectory(prefix="tidal-bundle-") as tmp:
            temp_dir = Path(tmp)
            exe_path = extract_exe_from_nupkg(
                download_package(RELEASES_URL, temp_dir), temp_dir
            )
            img = PeImage(exe_path)
    bundle = None
    recipient = None
    blobs = []
    for func_start in img.discover_functions():
        captured = img.decode_function(func_start)
        if not captured:
            continue
        joined = b"".join(captured)
        blobs.append(joined)
        print("[+] decoded %d strings from %#x" % (len(captured), func_start))
        if bundle is None and (b"smime.p7m" in joined or b"MIME-Version" in joined):
            bundle = joined
        if recipient is None:
            try:
                recipient = find_recipient_credentials(blobs)
            except RuntimeError:
                pass
        if bundle and recipient:
            break
    if not bundle:
        print("[-] cert bundle not found", file=sys.stderr)
        return 1
    if not recipient:
        print("[-] recipient key/cert not found", file=sys.stderr)
        return 1

    plaintext = decrypt_enveloped(bundle, recipient[0])
    key_pem = cert_pem = None
    for label, pem in parse_pem_blocks(plaintext):
        if label in PRIVATE_KEY_LABELS:
            key_pem = pem
        elif label == "CERTIFICATE":
            cert_pem = pem
    if not key_pem or not cert_pem:
        raise RuntimeError("decrypted payload missing key or certificate")
    key = load_key(key_pem)
    cert = load_cert(cert_pem)
    if key.public_key().public_numbers() != cert.public_key().public_numbers():
        raise RuntimeError("recovered key does not match recovered certificate")

    cert_path = out_dir / "cert.pem"
    key_path = out_dir / "key.pem"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    try:
        key_path.chmod(0o600)
    except OSError:
        pass

    print("[+] wrote %s (%d bytes)" % (cert_path, len(cert_pem)))
    print("[+] wrote %s (%d bytes)" % (key_path, len(key_pem)))
    print("    subject: %s" % cert.subject.rfc4514_string())
    print("    issuer : %s" % cert.issuer.rfc4514_string())
    print("    serial : %x" % cert.serial_number)
    print("    key    : %s %d-bit" % (type(key).__name__, getattr(key, "key_size", 0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
