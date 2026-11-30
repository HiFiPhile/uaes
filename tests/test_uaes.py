import os
import uaes

try:
    import ctypes
    HAS_CTYPES = True
except ImportError:
    HAS_CTYPES = False

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import cmac
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

# ==============================================================================
# HARDCODED NIST TEST VECTORS (Known Answer Tests)
# ==============================================================================

NIST_VECTORS = [
    {
        "name": "NIST_ECB_128",
        "mode": "ECB",
        "key": bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        "iv": None,
        "pt": bytes.fromhex("00112233445566778899aabbccddeeff"),
        "ct": bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_ECB_192",
        "mode": "ECB",
        "key": bytes.fromhex("000102030405060708090a0b0c0d0e0f1011121314151617"),
        "iv": None,
        "pt": bytes.fromhex("00112233445566778899aabbccddeeff"),
        "ct": bytes.fromhex("dda97ca4864cdfe06eaf70a0ec0d7191"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_ECB_256",
        "mode": "ECB",
        "key": bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        "iv": None,
        "pt": bytes.fromhex("00112233445566778899aabbccddeeff"),
        "ct": bytes.fromhex("8ea2b7ca516745bfeafc49904b496089"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_CBC_128",
        "mode": "CBC",
        "key": bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
        "iv": bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": bytes.fromhex("7649abac8119b246cee98e9b12e9197d"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_CTR_128",
        "mode": "CTR",
        "key": bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
        "iv": bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": bytes.fromhex("874d6191b620e3261bef6864990db6ce"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_GCM_128",
        "mode": "GCM",
        "key": bytes.fromhex("feffe9928665731c6d6a8f9467308308"),
        "iv": bytes.fromhex("cafebabefacedbaddecaf888"),
        "pt": bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"),
        "ct": bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"),
        "aad": bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        "tag": bytes.fromhex("da80ce830cfda02da2a218a1744f4c76")
    },
    {
        "name": "NIST_CMAC_128",
        "mode": "CMAC",
        "key": bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
        "iv": None,
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": b"",
        "aad": b"",
        "tag": bytes.fromhex("070a16b46b4d4144f79bdd9dd04a287c")
    },
    {
        "name": "NIST_CBC_192",
        "mode": "CBC",
        "key": bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
        "iv": bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": bytes.fromhex("4f021db243bc633d7178183a9fa071e8"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_CTR_192",
        "mode": "CTR",
        "key": bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
        "iv": bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": bytes.fromhex("1abc932417521ca24f2b0459fe7e6e0b"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_CMAC_192",
        "mode": "CMAC",
        "key": bytes.fromhex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
        "iv": None,
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": b"",
        "aad": b"",
        "tag": bytes.fromhex("9e99a7bf31e710900662f65e617c5184")
    },
    {
        "name": "NIST_CBC_256",
        "mode": "CBC",
        "key": bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        "iv": bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_CTR_256",
        "mode": "CTR",
        "key": bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        "iv": bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"),
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": bytes.fromhex("601ec313775789a5b7a7f504bbf3d228"),
        "aad": b"",
        "tag": b""
    },
    {
        "name": "NIST_CMAC_256",
        "mode": "CMAC",
        "key": bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
        "iv": None,
        "pt": bytes.fromhex("6bc1bee22e409f96e93d7e117393172a"),
        "ct": b"",
        "aad": b"",
        "tag": bytes.fromhex("28a7023f452e8f82bd4bf28d8c37c35c")
    },
    {
        "name": "NIST_GCM_192",
        "mode": "GCM",
        "key": bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c"),
        "iv": bytes.fromhex("cafebabefacedbaddecaf888"),
        "pt": bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"),
        "ct": bytes.fromhex("3980ca0b3c00e841eb06fac4872a2757859e1ceaa6efd984628593b40ca1e19c7d773d00c144c525ac619d18c84a3f4718e2448b2fe324d9ccda2710acade256"),
        "aad": bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        "tag": bytes.fromhex("12c9ff85fbe15c9c5757bee6fac3c674")
    },
    {
        "name": "NIST_GCM_256",
        "mode": "GCM",
        "key": bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"),
        "iv": bytes.fromhex("cafebabefacedbaddecaf888"),
        "pt": bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"),
        "ct": bytes.fromhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"),
        "aad": bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2"),
        "tag": bytes.fromhex("2df7cd675b4f09163b41ebf980a7f638")
    }
]

# ==============================================================================
# DYNAMIC RANDOM TEST VECTORS (Using python's cryptography)
# ==============================================================================

def generate_random_vector(key_len, mode, pt_len=64, aad_len=32):
    key = os.urandom(key_len // 8)
    pt = os.urandom(pt_len)
    aad = os.urandom(aad_len) if aad_len > 0 else b""
    iv = b""
    ct = b""
    tag = b""

    if mode == "ECB":
        cipher = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend())
        encryptor = cipher.encryptor()
        ct = encryptor.update(pt) + encryptor.finalize()
    elif mode == "CBC":
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ct = encryptor.update(pt) + encryptor.finalize()
    elif mode == "CTR":
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ct = encryptor.update(pt) + encryptor.finalize()
    elif mode == "GCM":
        iv = os.urandom(12)
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        if aad:
            encryptor.authenticate_additional_data(aad)
        ct = encryptor.update(pt) + encryptor.finalize()
        tag = encryptor.tag
    elif mode == "CMAC":
        c = cmac.CMAC(algorithms.AES(key), backend=default_backend())
        c.update(pt)
        tag = c.finalize()

    return {
        "name": f"RND_{mode}_{key_len}",
        "mode": mode,
        "key": key,
        "iv": iv,
        "pt": pt,
        "ct": ct,
        "aad": aad,
        "tag": tag
    }

def generate_random_vectors():
    if not HAS_CRYPTOGRAPHY:
        return []

    rnd_vectors = []
    for key_len in [128, 192, 256]:
        for mode in ["ECB", "CBC", "CTR", "GCM", "CMAC"]:
            # Make sure pt length is block aligned for ECB and CBC
            if mode in ["ECB", "CBC"]:
                pt_len = 64
            else:
                pt_len = 61 # arbitrary non-block aligned size
            rnd_vectors.append(generate_random_vector(key_len, mode, pt_len=pt_len, aad_len=33 if mode == "GCM" else 0))
    return rnd_vectors

# ==============================================================================
# TEST RUNNER
# ==============================================================================

def run_tests():
    vectors = NIST_VECTORS + generate_random_vectors()
    passed = 0

    for v in vectors:
        name = v['name']
        try:
            if v['mode'] == 'ECB':
                ctx = uaes.AES_ECB(key=v['key'])
                # AES_ECB processes in blocks
                # Test multi-block at once
                ct_full = ctx.encrypt(v['pt'])
                assert ct_full == v['ct'], f"CT full mismatch. Expected {v['ct'].hex()}, got {ct_full.hex()}"
                pt_full = ctx.decrypt(v['ct'])
                assert pt_full == v['pt'], "PT full mismatch"

                # Test chunked processing
                ct = b''
                for i in range(0, len(v['pt']), 16):
                    ct += ctx.encrypt(v['pt'][i:i+16])
                assert ct == v['ct'], f"CT chunked mismatch. Expected {v['ct'].hex()}, got {ct.hex()}"

                pt = b''
                for i in range(0, len(v['ct']), 16):
                    pt += ctx.decrypt(v['ct'][i:i+16])
                assert pt == v['pt'], "PT chunked mismatch"

            elif v['mode'] == 'CBC':
                ctx = uaes.AES_CBC(key=v['key'], iv=v['iv'])
                # Test multi-block at once
                ct_full = ctx.encrypt(v['pt'])
                assert ct_full == v['ct'], f"CT full mismatch. Expected {v['ct'].hex()}, got {ct_full.hex()}"
                ctx = uaes.AES_CBC(key=v['key'], iv=v['iv'])
                pt_full = ctx.decrypt(v['ct'])
                assert pt_full == v['pt'], "PT full mismatch"

                # Test chunked processing
                ctx = uaes.AES_CBC(key=v['key'], iv=v['iv'])
                ct = b''
                for i in range(0, len(v['pt']), 16):
                    ct += ctx.encrypt(v['pt'][i:i+16])
                assert ct == v['ct'], f"CT chunked mismatch. Expected {v['ct'].hex()}, got {ct.hex()}"

                ctx = uaes.AES_CBC(key=v['key'], iv=v['iv'])
                pt = b''
                for i in range(0, len(v['ct']), 16):
                    pt += ctx.decrypt(v['ct'][i:i+16])
                assert pt == v['pt'], "PT chunked mismatch"

                # Test set_iv
                ctx_set_iv = uaes.AES_CBC(key=v['key'])
                ctx_set_iv.set_iv(v['iv'])
                ct_set_iv = b''
                for i in range(0, len(v['pt']), 16):
                    ct_set_iv += ctx_set_iv.encrypt(v['pt'][i:i+16])
                assert ct_set_iv == v['ct'], "set_iv CT mismatch"

            elif v['mode'] == 'CTR':
                ctx = uaes.AES_CTR(key=v['key'], iv=v['iv'])
                ct = ctx.crypt(v['pt'])
                assert ct == v['ct'], f"CT mismatch. Expected {v['ct'].hex()}, got {ct.hex()}"

                ctx = uaes.AES_CTR(key=v['key'], iv=v['iv'])
                pt = ctx.crypt(v['ct'])
                assert pt == v['pt'], "PT mismatch"

                # Test set_iv and set_ctr
                ctx_set_iv = uaes.AES_CTR(key=v['key'])
                ctx_set_iv.set_iv(v['iv'])
                ct_set_iv = ctx_set_iv.crypt(v['pt'])
                assert ct_set_iv == v['ct'], "set_iv CT mismatch"

                ctx_set_ctr = uaes.AES_CTR(key=v['key'])
                ctr_val = int.from_bytes(v['iv'][12:16], byteorder='big')
                ctx_set_ctr.set_iv(iv=v['iv'], ctr=ctr_val)
                ct_set_ctr = ctx_set_ctr.crypt(v['pt'])
                assert ct_set_ctr == v['ct'], "set_ctr CT mismatch"

            elif v['mode'] == 'GCM':
                ctx = uaes.AES_GCM(key=v['key'], iv=v['iv'])
                ct, tag = ctx.encrypt(data=v['pt'], aad=v['aad'] if v['aad'] else None, tag_len=len(v['tag']))
                assert ct == v['ct'], f"CT mismatch. Expected {v['ct'].hex()}, got {ct.hex()}"
                assert tag == v['tag'], f"Tag mismatch. Expected {v['tag'].hex()}, got {tag.hex()}"

                ctx = uaes.AES_GCM(key=v['key'], iv=v['iv'])
                pt = ctx.decrypt(data=v['ct'], tag=v['tag'], aad=v['aad'] if v['aad'] else None)
                assert pt == v['pt'], "PT mismatch"

                # Test set_iv
                ctx_set_iv = uaes.AES_GCM(key=v['key'])
                ctx_set_iv.set_iv(v['iv'])
                ct_set_iv, tag_set_iv = ctx_set_iv.encrypt(data=v['pt'], aad=v['aad'] if v['aad'] else None, tag_len=len(v['tag']))
                assert ct_set_iv == v['ct'] and tag_set_iv == v['tag'], "set_iv CT/Tag mismatch"

            elif v['mode'] == 'CMAC':
                ctx = uaes.AES_CMAC(key=v['key'])
                tag = ctx.cmac(data=v['pt'], mac_len=len(v['tag']))
                assert tag == v['tag'], f"Tag mismatch. Expected {v['tag'].hex()}, got {tag.hex()}"

            print(f"[PASS] {name}")
            passed += 1
        except Exception as e:
            print(f"[FAIL] {name}: {e}")

    print(f"Passed {passed} / {len(vectors)} tests.")
    if passed != len(vectors):
        exit(1)

def run_into_tests():
    """Test all _into (in-place) methods against the same vectors."""
    vectors = NIST_VECTORS + generate_random_vectors()
    passed = 0
    total = 0

    for v in vectors:
        name = v['name'] + "_into"
        try:
            if v['mode'] == 'ECB':
                total += 1
                # encrypt_into
                buf = bytearray(v['pt'])
                ctx = uaes.AES_ECB(key=v['key'])
                ctx.encrypt_into(buf)
                assert buf == v['ct'], f"CT mismatch. Expected {v['ct'].hex()}, got {buf.hex()}"

                # decrypt_into
                ctx.decrypt_into(buf)
                assert buf == v['pt'], "PT mismatch"

                # Verify bytes input is rejected
                try:
                    ctx.encrypt_into(v['pt'])
                    assert False, "Should reject bytes input"
                except TypeError:
                    pass

            elif v['mode'] == 'CBC':
                total += 1
                # encrypt_into
                buf = bytearray(v['pt'])
                ctx = uaes.AES_CBC(key=v['key'], iv=v['iv'])
                ctx.encrypt_into(buf)
                assert buf == v['ct'], f"CT mismatch. Expected {v['ct'].hex()}, got {buf.hex()}"

                # decrypt_into
                ctx2 = uaes.AES_CBC(key=v['key'], iv=v['iv'])
                ctx2.decrypt_into(buf)
                assert buf == v['pt'], "PT mismatch"

            elif v['mode'] == 'CTR':
                total += 1
                # crypt_into (encrypt)
                buf = bytearray(v['pt'])
                ctx = uaes.AES_CTR(key=v['key'], iv=v['iv'])
                ctx.crypt_into(buf)
                assert buf == v['ct'], f"CT mismatch. Expected {v['ct'].hex()}, got {buf.hex()}"

                # crypt_into (decrypt)
                ctx2 = uaes.AES_CTR(key=v['key'], iv=v['iv'])
                ctx2.crypt_into(buf)
                assert buf == v['pt'], "PT mismatch"

            elif v['mode'] == 'GCM':
                total += 1
                # encrypt_into: returns tag, encrypts buffer in-place
                buf = bytearray(v['pt'])
                ctx = uaes.AES_GCM(key=v['key'], iv=v['iv'])
                tag = ctx.encrypt_into(buf, aad=v['aad'] if v['aad'] else None, tag_len=len(v['tag']))
                assert buf == v['ct'], f"CT mismatch. Expected {v['ct'].hex()}, got {bytes(buf).hex()}"
                assert tag == v['tag'], f"Tag mismatch. Expected {v['tag'].hex()}, got {tag.hex()}"

                # decrypt_into: decrypts in-place, returns None
                ctx2 = uaes.AES_GCM(key=v['key'], iv=v['iv'])
                result = ctx2.decrypt_into(buf, tag=v['tag'], aad=v['aad'] if v['aad'] else None)
                assert result is None, "decrypt_into should return None"
                assert buf == v['pt'], "PT mismatch"

                # Verify bad tag raises ValueError
                ctx3 = uaes.AES_GCM(key=v['key'], iv=v['iv'])
                bad_tag = bytes(len(v['tag']))
                buf_bad = bytearray(v['ct'])
                try:
                    ctx3.decrypt_into(buf_bad, tag=bad_tag, aad=v['aad'] if v['aad'] else None)
                    assert False, "Should raise ValueError for bad tag"
                except ValueError:
                    pass

            elif v['mode'] == 'CMAC':
                # No _into method for CMAC
                continue

            print(f"[PASS] {name}")
            passed += 1
        except Exception as e:
            print(f"[FAIL] {name}: {e}")

    print(f"Passed {passed} / {total} _into tests.")
    if passed != total:
        exit(1)

# ==============================================================================
# SHARED BYTES OBJECTS (0- and 1-byte data)
# ==============================================================================

# CPython hands out one shared object for b'' and one cached object per 1-byte
# value. A method that copies its input with PyBytes_FromStringAndSize(data, len)
# and then ciphers that copy in place writes into the shared object: bytes([0x78])
# stops reading b'x' for the whole interpreter, and a second call with the same
# key and IV sees a different input. Results are compared through .hex() and
# ints, which read the content rather than going through those cached objects.

SHARED_KEY = bytes(range(16))
SHARED_CTR_IV = bytes(range(16, 32))
SHARED_GCM_IV = bytes(range(32, 44))
SHARED_AAD = b'h'

def assert_one_byte_objects_intact():
    for b in range(256):
        assert bytes([b])[0] == b, f"bytes([{b:#04x}]) now reads {bytes([b]).hex()}"

def shared_ctr_one_byte():
    keystream = bytearray(1)
    uaes.AES_CTR(key=SHARED_KEY, iv=SHARED_CTR_IV).crypt_into(keystream)
    # A zero keystream byte would make a write-through invisible.
    assert keystream[0] != 0, "test key/IV give a zero keystream byte"

    for b in range(256):
        c = b ^ keystream[0]
        for _ in range(3):
            out = uaes.AES_CTR(key=SHARED_KEY, iv=SHARED_CTR_IV).crypt(bytes([b]))
            assert out.hex() == f"{c:02x}", f"crypt(bytes([{b:#04x}])) gave {out.hex()}, expected {c:02x}"
        assert bytes([b])[0] == b, f"crypt changed bytes([{b:#04x}]) to {bytes([b]).hex()}"
    assert_one_byte_objects_intact()

def shared_gcm_one_byte():
    for b in range(256):
        ref = bytearray([b])
        ref_tag = uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).encrypt_into(ref, aad=SHARED_AAD)
        c = ref[0]
        assert c != b, "test key/IV give a zero keystream byte"

        for _ in range(3):
            ct, tag = uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).encrypt(bytes([b]), aad=SHARED_AAD)
            assert ct.hex() == ref.hex(), f"encrypt(bytes([{b:#04x}])) gave {ct.hex()}, expected {ref.hex()}"
            assert tag == ref_tag, f"encrypt(bytes([{b:#04x}])) gave tag {tag.hex()}, expected {ref_tag.hex()}"
        assert bytes([b])[0] == b, f"encrypt changed bytes([{b:#04x}]) to {bytes([b]).hex()}"

        for _ in range(3):
            pt = uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).decrypt(bytes([c]), ref_tag, aad=SHARED_AAD)
            assert pt.hex() == f"{b:02x}", f"decrypt(bytes([{c:#04x}])) gave {pt.hex()}, expected {b:02x}"
        assert bytes([c])[0] == c, f"decrypt changed bytes([{c:#04x}]) to {bytes([c]).hex()}"
    assert_one_byte_objects_intact()

def shared_ecb_cbc_empty():
    for _ in range(3):
        assert uaes.AES_ECB(key=SHARED_KEY).encrypt(b'') == b'', "ECB encrypt(b'') not empty"
        assert uaes.AES_ECB(key=SHARED_KEY).decrypt(b'') == b'', "ECB decrypt(b'') not empty"
        assert uaes.AES_CBC(key=SHARED_KEY, iv=SHARED_CTR_IV).encrypt(b'') == b'', "CBC encrypt(b'') not empty"
        assert uaes.AES_CBC(key=SHARED_KEY, iv=SHARED_CTR_IV).decrypt(b'') == b'', "CBC decrypt(b'') not empty"
    assert len(b'') == 0

def shared_ctr_empty():
    block = bytes(range(16))
    expected = uaes.AES_CTR(key=SHARED_KEY, iv=SHARED_CTR_IV).crypt(block)
    ctx = uaes.AES_CTR(key=SHARED_KEY, iv=SHARED_CTR_IV)
    for _ in range(3):
        assert ctx.crypt(b'') == b'', "crypt(b'') not empty"
    # Empty data must not use up keystream.
    assert ctx.crypt(block) == expected, "crypt(b'') moved the counter"
    assert len(b'') == 0

def shared_gcm_empty():
    # NIST GCM test case 1: zero key, zero IV, no plaintext, no AAD.
    nist_tag = bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a")
    for _ in range(3):
        ct, tag = uaes.AES_GCM(key=bytes(16), iv=bytes(12)).encrypt(b'')
        assert ct == b'' and tag == nist_tag, f"encrypt(b'') gave ({ct.hex()}, {tag.hex()})"
        pt = uaes.AES_GCM(key=bytes(16), iv=bytes(12)).decrypt(b'', nist_tag)
        assert pt == b'', "decrypt(b'') not empty"

    ref_tag = uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).encrypt_into(bytearray(), aad=SHARED_AAD)
    for _ in range(3):
        ct, tag = uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).encrypt(b'', aad=SHARED_AAD)
        assert ct == b'' and tag == ref_tag, f"encrypt(b'', aad) gave ({ct.hex()}, {tag.hex()})"
        pt = uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).decrypt(b'', ref_tag, aad=SHARED_AAD)
        assert pt == b'', "decrypt(b'', aad) not empty"

    # The tag is still checked when there is no data.
    try:
        uaes.AES_GCM(key=SHARED_KEY, iv=SHARED_GCM_IV).decrypt(b'', bytes(16), aad=SHARED_AAD)
        assert False, "Should raise ValueError for bad tag"
    except ValueError:
        pass
    assert len(b'') == 0

def run_cases(cases, what):
    passed = 0

    for name, case in cases:
        try:
            case()
            print(f"[PASS] {name}")
            passed += 1
        except Exception as e:
            print(f"[FAIL] {name}: {e}")

    print(f"Passed {passed} / {len(cases)} {what} tests.")
    if passed != len(cases):
        exit(1)

def run_shared_bytes_tests():
    """encrypt/decrypt/crypt of 0- and 1-byte data must leave CPython's shared bytes objects alone."""
    run_cases([
        ("SHARED_CTR_1B", shared_ctr_one_byte),
        ("SHARED_GCM_1B", shared_gcm_one_byte),
        ("SHARED_ECB_CBC_0B", shared_ecb_cbc_empty),
        ("SHARED_CTR_0B", shared_ctr_empty),
        ("SHARED_GCM_0B", shared_gcm_empty),
    ], "shared bytes")

# ==============================================================================
# TAG AND MAC LENGTHS
# ==============================================================================

# GCM tags must be 4, 8 or 12 to 16 bytes (NIST SP 800-38D, with its Appendix C
# for 4 and 8). An empty tag used to authenticate anything, and a tag_len out of
# range returned uninitialised bytes. CMAC MACs may be truncated to 1..16 bytes.

GCM_TAG_LENS_OK = [4, 8, 12, 13, 14, 15, 16]
GCM_TAG_LENS_BAD = [0, 1, 7, 9, 11, 17]
GCM_PT = bytes(range(37))

def expect_value_error(call, what):
    try:
        call()
    except ValueError:
        return
    raise AssertionError(f"{what} should raise ValueError")

def gcm(key=SHARED_KEY, iv=SHARED_GCM_IV):
    return uaes.AES_GCM(key=key, iv=iv)

def gcm_tag_lengths_allowed():
    ct, full_tag = gcm().encrypt(GCM_PT, aad=SHARED_AAD)
    for n in GCM_TAG_LENS_OK:
        ct_n, tag = gcm().encrypt(GCM_PT, aad=SHARED_AAD, tag_len=n)
        assert ct_n == ct and tag == full_tag[:n], f"encrypt tag_len={n} gave tag {tag.hex()}"
        buf = bytearray(GCM_PT)
        tag_into = gcm().encrypt_into(buf, aad=SHARED_AAD, tag_len=n)
        assert buf == ct and tag_into == full_tag[:n], f"encrypt_into tag_len={n} gave tag {tag_into.hex()}"

        assert gcm().decrypt(ct, tag, aad=SHARED_AAD) == GCM_PT, f"decrypt with a {n}-byte tag"
        gcm().decrypt_into(buf, tag, aad=SHARED_AAD)
        assert buf == GCM_PT, f"decrypt_into with a {n}-byte tag"

        wrong = bytes([tag[0] ^ 1]) + tag[1:]
        expect_value_error(lambda: gcm().decrypt(ct, wrong, aad=SHARED_AAD), f"decrypt with a wrong {n}-byte tag")

def gcm_tag_lengths_refused():
    ct, full_tag = gcm().encrypt(GCM_PT, aad=SHARED_AAD)
    for n in GCM_TAG_LENS_BAD + [-1, 256]:
        expect_value_error(lambda: gcm().encrypt(GCM_PT, aad=SHARED_AAD, tag_len=n), f"encrypt tag_len={n}")
        buf = bytearray(GCM_PT)
        expect_value_error(lambda: gcm().encrypt_into(buf, aad=SHARED_AAD, tag_len=n), f"encrypt_into tag_len={n}")
        assert buf == GCM_PT, f"refused encrypt_into tag_len={n} changed the buffer"

    for n in GCM_TAG_LENS_BAD:
        # The start of the right tag (or all of it and one byte more): a short
        # one used to pass, comparing only its own length.
        tag = (full_tag + b'\x00')[:n]
        expect_value_error(lambda: gcm().decrypt(ct, tag, aad=SHARED_AAD), f"decrypt with a {n}-byte tag")
        buf = bytearray(ct)
        expect_value_error(lambda: gcm().decrypt_into(buf, tag, aad=SHARED_AAD), f"decrypt_into with a {n}-byte tag")
        assert buf == ct, f"refused decrypt_into with a {n}-byte tag changed the buffer"

def cmac_mac_lengths():
    v = next(v for v in NIST_VECTORS if v['name'] == "NIST_CMAC_128")
    ctx = uaes.AES_CMAC(key=v['key'])
    for n in range(1, 17):
        mac = ctx.cmac(v['pt'], mac_len=n)
        assert mac == v['tag'][:n], f"mac_len={n} gave {mac.hex()}, expected {v['tag'][:n].hex()}"
    for n in [0, 17, -1, 256]:
        expect_value_error(lambda: ctx.cmac(v['pt'], mac_len=n), f"cmac mac_len={n}")

def run_length_tests():
    run_cases([
        ("GCM_TAG_LEN_ALLOWED", gcm_tag_lengths_allowed),
        ("GCM_TAG_LEN_REFUSED", gcm_tag_lengths_refused),
        ("CMAC_MAC_LEN", cmac_mac_lengths),
    ], "tag/MAC length")

# ==============================================================================
# UNALIGNED BUFFERS
# ==============================================================================

# The C core works on data as 32-bit words. On ARMv5 (ARM926EJ-S) an unaligned
# word access silently loads rotated data and stores to the rounded-down
# address, so uaes must give the core aligned memory whatever the caller passes.
# On x86 these tests check the results and the guard bytes around the buffer;
# a build with -fsanitize=alignment also catches any misaligned access.

GUARD = 0xA5

def address(buf):
    return ctypes.addressof(ctypes.c_char.from_buffer(buf))

def guarded(data, offset):
    """A bytearray holding `data` at `offset` (1..3) bytes past a word boundary, guard bytes either side, and where it starts."""
    backing = bytearray([GUARD]) * (len(data) + 12)
    start = 4 + (offset - address(backing)) % 4
    backing[start:start + len(data)] = data
    return backing, start

def readonly_at(data, offset):
    """`data` in a ctypes array `offset` bytes past a word boundary: "y#" takes it as a read-only bytes-like object."""
    backing, start = guarded(data, offset)
    return (ctypes.c_char * len(data)).from_buffer(backing, start)

def check_into_on(buf, mode, pt):
    """Run `mode`'s *_into methods on `buf` (holding `pt`) against the bytes-returning methods."""
    key, aad = SHARED_KEY, SHARED_AAD
    if mode == 'ECB':
        ct = uaes.AES_ECB(key=key).encrypt(pt)
        uaes.AES_ECB(key=key).encrypt_into(buf)
        assert bytes(buf) == ct, f"encrypt_into gave {bytes(buf).hex()}, expected {ct.hex()}"
        uaes.AES_ECB(key=key).decrypt_into(buf)
    elif mode == 'CBC':
        ct = uaes.AES_CBC(key=key, iv=SHARED_CTR_IV).encrypt(pt)
        uaes.AES_CBC(key=key, iv=SHARED_CTR_IV).encrypt_into(buf)
        assert bytes(buf) == ct, f"encrypt_into gave {bytes(buf).hex()}, expected {ct.hex()}"
        uaes.AES_CBC(key=key, iv=SHARED_CTR_IV).decrypt_into(buf)
    elif mode == 'CTR':
        ct = uaes.AES_CTR(key=key, iv=SHARED_CTR_IV).crypt(pt)
        uaes.AES_CTR(key=key, iv=SHARED_CTR_IV).crypt_into(buf)
        assert bytes(buf) == ct, f"crypt_into gave {bytes(buf).hex()}, expected {ct.hex()}"
        uaes.AES_CTR(key=key, iv=SHARED_CTR_IV).crypt_into(buf)
    elif mode == 'GCM':
        ct, tag = gcm().encrypt(pt, aad=aad)
        tag_into = gcm().encrypt_into(buf, aad=aad)
        assert bytes(buf) == ct, f"encrypt_into gave {bytes(buf).hex()}, expected {ct.hex()}"
        assert tag_into == tag, f"encrypt_into gave tag {tag_into.hex()}, expected {tag.hex()}"
        expect_value_error(lambda: gcm().decrypt_into(buf, bytes(16), aad=aad), "decrypt_into with a wrong tag")
        assert bytes(buf) == ct, "refused decrypt_into changed the buffer"
        gcm().decrypt_into(buf, tag, aad=aad)
    assert bytes(buf) == pt, f"decrypt gave {bytes(buf).hex()}, expected {pt.hex()}"

def unaligned_into():
    sizes = {'ECB': (16, 48), 'CBC': (16, 48), 'CTR': (1, 16, 33, 61), 'GCM': (0, 1, 16, 33, 61)}
    for mode, lengths in sizes.items():
        for n in lengths:
            pt = bytes((i * 7 + n) & 0xFF for i in range(n))
            for offset in (1, 2, 3):
                backing, start = guarded(pt, offset)
                view = memoryview(backing)[start:start + n]
                assert n == 0 or address(view) % 4 == offset
                try:
                    check_into_on(view, mode, pt)
                except AssertionError as e:
                    raise AssertionError(f"{mode} {n} bytes at +{offset}: {e}") from None
                assert set(backing[:start]) == {GUARD} and set(backing[start + n:]) == {GUARD}, \
                    f"{mode} {n} bytes at +{offset} wrote outside the buffer"

            # A bytearray whose start moved up after deleting its first byte.
            ba = bytearray(b'\x00') + pt
            del ba[0]
            check_into_on(ba, mode, pt)

def unaligned_readonly():
    key, ctr_iv, gcm_iv = SHARED_KEY, SHARED_CTR_IV, SHARED_GCM_IV
    aad = bytes(range(100, 133))
    for offset in (1, 2, 3):
        ro = lambda data: readonly_at(data, offset)
        for n in (0, 1, 16, 17, 32, 61):
            msg = bytes((i * 11 + n) & 0xFF for i in range(n))

            # CMAC reads its input in place, as words.
            for mac_len in (4, 16):
                mac = uaes.AES_CMAC(key=ro(key)).cmac(ro(msg), mac_len=mac_len)
                assert mac == uaes.AES_CMAC(key=key).cmac(msg, mac_len=mac_len), f"cmac of {n} bytes at +{offset}"

            ctx = uaes.AES_CTR(key=ro(key))
            ctx.set_iv(ro(ctr_iv))
            assert ctx.crypt(ro(msg)) == uaes.AES_CTR(key=key, iv=ctr_iv).crypt(msg), f"CTR crypt of {n} bytes at +{offset}"

            ct, tag = gcm().encrypt(msg, aad=aad)
            assert gcm(ro(key), ro(gcm_iv)).encrypt(ro(msg), aad=ro(aad)) == (ct, tag), f"GCM encrypt of {n} bytes at +{offset}"
            ctx = uaes.AES_GCM(key=ro(key))
            ctx.set_iv(ro(gcm_iv))
            assert ctx.decrypt(ro(ct), ro(tag), aad=ro(aad)) == msg, f"GCM decrypt of {n} bytes at +{offset}"
            buf = bytearray(ct)
            gcm().decrypt_into(buf, ro(tag), aad=ro(aad))
            assert buf == msg, f"GCM decrypt_into with tag and aad at +{offset}"

        for n in (16, 48):
            msg = bytes((i * 13 + n) & 0xFF for i in range(n))
            ct = uaes.AES_ECB(key=key).encrypt(msg)
            assert uaes.AES_ECB(key=ro(key)).encrypt(ro(msg)) == ct, f"ECB encrypt of {n} bytes at +{offset}"
            assert uaes.AES_ECB(key=ro(key)).decrypt(ro(ct)) == msg, f"ECB decrypt of {n} bytes at +{offset}"
            ct = uaes.AES_CBC(key=key, iv=ctr_iv).encrypt(msg)
            assert uaes.AES_CBC(key=ro(key), iv=ro(ctr_iv)).encrypt(ro(msg)) == ct, f"CBC encrypt of {n} bytes at +{offset}"
            ctx = uaes.AES_CBC(key=ro(key))
            ctx.set_iv(ro(ctr_iv))
            assert ctx.decrypt(ro(ct)) == msg, f"CBC decrypt of {n} bytes at +{offset}"

def run_unaligned_tests():
    if not HAS_CTYPES:
        print("Skipped unaligned buffer tests (no ctypes).")
        return
    run_cases([
        ("UNALIGNED_INTO", unaligned_into),
        ("UNALIGNED_READONLY", unaligned_readonly),
    ], "unaligned buffer")

if __name__ == '__main__':
    run_tests()
    print()
    run_into_tests()
    print()
    run_shared_bytes_tests()
    print()
    run_length_tests()
    print()
    run_unaligned_tests()
