"""Decrypts files from cryptically with none of its code.

This was written from docs/format.md. OpenSSL 3.5 or later does the cryptography, and Python the rest.
"make independent" runs it in a container without a network. It makes keys and files of every kind with
the program that it is given, decrypts them here, and compares the content. It also reads the samples in
testdata/v1. If it fails, either the program or its documentation is wrong.
"""

import base64, ctypes, ctypes.util, hashlib, hmac, json, os, re, subprocess, sys, tempfile, zlib

LABEL = b"cryptically/v1"
PQ, RSA, PART = "mlkem768-x25519", "rsa-oaep-sha256", "part"
CHUNK = 65536
PASSPHRASE = b"four quiet green lamps"

work = tempfile.mkdtemp()
crypto = ctypes.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so.3")
crypto.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
crypto.EVP_aes_256_gcm.restype = ctypes.c_void_p


def need(condition, problem):
    if not condition:
        raise ValueError(problem)


def openssl(*args, **files):
    """Runs OpenSSL. An argument such as "@key" is the path of a file that has the content of "key"."""
    paths = {}
    for name, content in files.items():
        paths["@" + name] = os.path.join(work, name)
        with open(paths["@" + name], "wb") as file:
            file.write(content)
    done = subprocess.run(["openssl", *[paths.get(a, a) for a in args]], capture_output=True)
    need(done.returncode == 0, "openssl %s: %s" % (args[0], done.stderr.decode()))
    return done.stdout


def secret_of(*args, **files):
    path = os.path.join(work, "secret")
    openssl(*args, path, **files)
    with open(path, "rb") as file:
        return file.read()


def open_gcm(key, nonce, sealed, extra=b""):
    context, count = ctypes.c_void_p(crypto.EVP_CIPHER_CTX_new()), ctypes.c_int()
    body, tag = sealed[:-16], sealed[-16:]
    out = ctypes.create_string_buffer(len(body) + 16)
    # The nonce has the default size of 12 bytes. Command 0x11 sets the tag to compare with.
    good = crypto.EVP_DecryptInit_ex(context, ctypes.c_void_p(crypto.EVP_aes_256_gcm()), None, key, nonce)
    if extra:
        good &= crypto.EVP_DecryptUpdate(context, None, ctypes.byref(count), extra, len(extra))
    good &= crypto.EVP_DecryptUpdate(context, out, ctypes.byref(count), body, len(body))
    good &= crypto.EVP_CIPHER_CTX_ctrl(context, 0x11, 16, tag)
    good &= crypto.EVP_DecryptFinal_ex(context, ctypes.create_string_buffer(16), ctypes.byref(count))
    crypto.EVP_CIPHER_CTX_free(context)
    need(good == 1, "a chunk is not authentic")
    return out.raw[: len(body)]


def extract(salt, secret):
    return hmac.digest(salt or bytes(32), secret, "sha256")


def expand(key, info, size):
    out, block = b"", b""
    while len(out) < size:
        block = hmac.digest(key, block + info + bytes([len(out) // 32 + 1]), "sha256")
        out += block
    return out[:size]


def der(tag, *content):
    body = b"".join(content)
    size = len(body)
    length = bytes([size]) if size < 128 else bytes([0x82]) + size.to_bytes(2, "big")
    return bytes([tag]) + length + body


def pem(data):
    kind, body = re.search(rb"-----BEGIN ([A-Z ]+)-----(.*?)-----END", data, re.S).groups()
    return kind.decode(), base64.b64decode(body)


def private_key(data, phrase=PASSPHRASE):
    kind, body = pem(data)
    if kind != "CRYPTICALLY PROTECTED PRIVATE KEY":
        return kind, body
    header, sealed = body[:38], body[38:]
    passes, memory = int.from_bytes(header[1:5], "big"), int.from_bytes(header[5:9], "big")
    need(header[0] == 1, "unknown protection")
    path = os.path.join(work, "argon")
    openssl("kdf", "-keylen", "32", "-binary", "-kdfopt", "hexpass:" + phrase.hex(), "-kdfopt",
            "hexsalt:" + header[10:26].hex(), "-kdfopt", "iter:%d" % passes, "-kdfopt", "memcost:%d" % memory,
            "-kdfopt", "lanes:%d" % header[9], "-out", path, "ARGON2ID")
    with open(path, "rb") as file:
        key = file.read()
    return pem(open_gcm(key, header[26:38], sealed, header))


def hybrid_secret(seed, capsule, info):
    """Returns the secret that HPKE exports, for the KEM MLKEM768-X25519."""
    both = hashlib.shake_256(seed).digest(96)
    oid = bytes.fromhex("0609608648016503040402")
    lattice = der(0x30, b"\x02\x01\x00", der(0x30, oid), der(0x04, der(0x80, both[:64])))
    curve = bytes.fromhex("302e020100300506032b656e04220420") + both[64:]
    peer = bytes.fromhex("302a300506032b656e032100") + capsule[1088:]
    one = secret_of("pkeyutl", "-decap", "-inkey", "@lattice", "-in", "@capsule", "-secret", lattice=lattice, capsule=capsule[:1088])
    two = secret_of("pkeyutl", "-derive", "-inkey", "@curve", "-peerkey", "@peer", "-out", curve=curve, peer=peer)
    own = openssl("pkey", "-in", "@curve", "-pubout", "-outform", "DER", curve=curve)[-32:]
    shared = hashlib.sha3_256(one + two + capsule[1088:] + own + b"\\.//^\\").digest()

    suite = b"HPKE" + bytes.fromhex("647a0001ffff")
    label_extract = lambda salt, label, key: extract(salt, b"HPKE-v1" + suite + label + key)
    label_expand = lambda key, label, text: expand(key, b"\x00\x20HPKE-v1" + suite + label + text, 32)
    context = b"\x00" + label_extract(b"", b"psk_id_hash", b"") + label_extract(b"", b"info_hash", info)
    return label_expand(label_expand(label_extract(shared, b"secret", b""), b"exp", context), b"sec", LABEL)


def form_of(data):
    for form in (PQ, RSA, PART):
        if hashlib.sha256(LABEL + b" mark\0" + form.encode() + b"\0" + data[:16]).digest()[:16] == data[16:32]:
            return form
    return None


def read(path):
    with open(path, "rb") as file:
        data = file.read()
    return data if form_of(data) else base64.b64decode(data)


def signature_is_right(signer, own, bound, name, checksum, tail):
    kind, key = pem(signer)
    need(kind == "CRYPTICALLY SIGNING PUBLIC KEY", "not a signing key")
    digest = lambda form, key: hashlib.sha256(form.encode() + b"\0" + key).digest()
    who = digest("mldsa65-ed25519", key)
    need(tail[:32] == who, "another signer")
    message = LABEL + b" signature\0" + who + digest(*own) + hashlib.sha256(bound).digest() + hashlib.sha256(name).digest() + checksum
    curve = bytes.fromhex("302a300506032b6570032100") + key[:32]
    lattice = der(0x30, der(0x30, bytes.fromhex("0609608648016503040312")), der(0x03, b"\0", key[32:]))
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", "@curve", "-rawin", "-in", "@message", "-sigfile", "@signature",
            curve=curve, message=message, signature=tail[32:96])
    openssl("pkeyutl", "-verify", "-pubin", "-inkey", "@lattice", "-rawin", "-in", "@message", "-sigfile", "@signature",
            "-pkeyopt", "context-string:" + (LABEL + b" signature").decode(), lattice=lattice, message=message, signature=tail[96:])


def decrypt(data, key, bound, signer=None, own=None):
    kind, secret = key
    form = form_of(data)
    need(form in (PQ, RSA), "not an encrypted file")
    info = LABEL + b"\0" + form.encode() + b"\0" + bound
    if form == PQ:
        need(kind == "CRYPTICALLY PQ PRIVATE KEY", "wrong type of key")
        end = 32 + 1120
        shared = hybrid_secret(secret, data[32:end], info)
    else:
        size = int(re.search(rb"\((\d+) bit", openssl("pkey", "-in", "@rsa", "-noout", "-text", rsa=secret)).group(1)) // 8
        end = 32 + size
        shared = openssl("pkeyutl", "-decrypt", "-inkey", "@rsa", "-in", "@capsule", "-pkeyopt", "rsa_padding_mode:oaep",
                         "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_oaep_label:" + LABEL.hex(), rsa=secret, capsule=data[32:end])
    keys = expand(extract(data[:16], shared), info, 64)
    need(hmac.digest(keys[:32], data[:end], "sha256") == data[end : end + 32], "wrong key or name")

    body, plain, number = data[end + 32 :], b"", 0
    while True:
        sealed, body = body[: CHUNK + 16], body[CHUNK + 16 :]
        need(len(sealed) > 16, "a chunk is empty")
        plain += open_gcm(keys[32:], bytes(3) + number.to_bytes(8, "big") + bytes([not body]), sealed)
        number += 1
        if not body:
            break

    what, compression, size = plain[0], plain[1], int.from_bytes(plain[2:4], "big")
    name, rest = plain[4 : 4 + size], plain[4 + size :]
    tail = 32 + 32 + 64 + 3309 if what == 2 else 32
    content, tail = rest[:-tail], rest[-tail:]
    if compression == 1:
        content = zlib.decompress(content, -15)
    need(hashlib.sha256(content).digest() == tail[:32], "wrong checksum")
    if signer and what != 1:  # a manifest is never signed, and what it lists has to be
        need(what == 2, "not signed")
        signature_is_right(signer, own, bound, name, tail[:32], tail[32:])
    return what, name.decode(), content


def decrypt_file(path, key, signer=None, own=None):
    folder, file = os.path.split(path)
    stem = file.rsplit(".", 1)[0]
    data = read(path)
    if form_of(data) == PART:
        stem, extension = re.fullmatch(r"(.*)-\d{3,}(\..*)", file).groups()
        paths = sorted(p for p in os.listdir(folder) if re.fullmatch(re.escape(stem) + r"-\d{3,}" + re.escape(extension), p))
        data = b"".join(read(os.path.join(folder, p))[32:] for p in paths)
    what, name, content = decrypt(data, key, stem.encode(), signer, own)
    if what == 1:
        listed = json.loads(content)
        need(listed["version"] in (1, 2), "unknown manifest")
        need(listed["version"] == 2 or not signer, "a manifest of version 1 cannot have a signed file")
        data = b""
        for part in listed["parts"]:
            with open(os.path.join(folder, part["name"]), "rb") as file:
                raw = file.read()
            need(len(raw) == part["size"] and hashlib.sha256(raw).hexdigest() == part["sha256"], "a part was changed")
            data += read(os.path.join(folder, part["name"]))[32:]
        bound = (b"manifest\0" if listed["version"] == 2 else b"") + listed["boundName"].encode()
        what, name, content = decrypt(data, key, bound, signer, own)
        need(what != 1, "a manifest of a manifest")
    return name, content


def main(program, samples):
    folder = os.path.join(work, "files")
    os.mkdir(folder)
    os.chdir(folder)

    def run(*args):
        done = subprocess.run([program, *args], capture_output=True, text=True, env={"HOME": work, "PATH": os.environ["PATH"]})
        need(done.returncode == 0, "%s: %s" % (args, done.stderr))
        return done.stdout

    def load(path):
        with open(path, "rb") as file:
            return file.read()

    with open("pass", "wb") as file:
        file.write(PASSPHRASE)
    for kind in ("pq", "rsa"):
        run("keygen", "--type", kind, kind)
        run("keygen", "--type", kind, "--passphrase-file", "pass", kind + "-safe")
    run("keygen", "--signing", "me")
    signer = load("me_signing_public.pem")
    count = 0

    for size in (0, 1, 65000, 65493, 65494, 65495, 65536, 200000, 1000000):
        content = os.urandom(size // 2) + bytes(size - size // 2)
        with open("content.bin", "wb") as file:
            file.write(content)
        for kind in ("pq", "rsa", "pq-safe", "rsa-safe") if size == 200000 else ("pq", "rsa"):
            key = private_key(load(kind + "_private.pem"))
            for options in ([], ["-z"], ["-t"], ["-r"], ["-s", "50K"], ["-r", "-s", "50K", "-z", "-t"], ["--sign", "me_signing_private.pem"],
                            ["-r", "-s", "50K", "--sign", "me_signing_private.pem"]):
                target = tempfile.mkdtemp(dir=folder)
                output = run("encrypt", "-k", kind + "_public.pem", "-o", target, *options, "content.bin")
                made = re.findall(r"(?m)^  manifest +(\S+)", output) or re.findall(r"(?m)^  made +(\S+)", output)
                public = pem(load(kind + "_public.pem"))[1]
                # An RSA key is in its PKCS #1 form here, which follows 24 bytes of the usual one.
                own = (PQ, public) if kind.startswith("pq") else (RSA, public[24:])
                got = decrypt_file(made[0], key, signer if "--sign" in options else None, own)
                need(got == ("content.bin", content), "%s, %d bytes, %s: the content is not the same" % (kind, size, options))
                count += 1

    # A changed file has to be refused here too, or this proves nothing.
    data = bytearray(read(made[0]))
    data[-1] ^= 1
    try:
        decrypt(bytes(data), key, os.path.basename(made[0]).rsplit(".", 1)[0].encode())
        need(False, "it accepted a changed file")
    except ValueError as problem:
        need("authentic" in str(problem), str(problem))

    old = "A sample of format 1.\n".encode()
    for file, key in (("sample.txt.encoded", "pq"), ("sample.txt.rsa", "rsa"), ("signed.txt.encoded", "pq"), (load(samples + "/manifest-name.txt").decode().strip(), "pq")):
        need(decrypt_file(os.path.join(samples, file), private_key(load("%s/%s_private.key" % (samples, key)), b"a passphrase for tests"))[1] == old, file)
        count += 1

    print("%d files were decrypted without any code from cryptically" % count)


main(*sys.argv[1:])
