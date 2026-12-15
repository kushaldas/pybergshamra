"""Comprehensive tests for pybergshamra — Python bindings for Bergshamra XML Security."""

import hashlib
import os
from pathlib import Path

import pytest
import re

import pyuppsala

import pybergshamra
from pybergshamra import (
    Algorithm,
    BergshamraError,
    C14nMode,
    CertificateError,
    CryptoError,
    DsigContext,
    EncContext,
    EncryptionError,
    Key,
    KeyLoadError,
    KeysManager,
    KeyUsage,
    VerifiedKeyInfo,
    VerifiedReference,
    VerifyResult,
    XmlError,
)

# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------

TEST_DATA = Path(__file__).resolve().parent.parent / "test-data"
KEYS_DIR = TEST_DATA / "keys"
RSA_DIR = KEYS_DIR / "rsa"
EC_DIR = KEYS_DIR / "ec"
DSIG_DIR = TEST_DATA / "aleksey-xmldsig-01"
ENC_DIR = TEST_DATA / "aleksey-xmlenc-01"
SIGNED_DIR = TEST_DATA / "signedxml"


@pytest.fixture
def rsa_private_key():
    """Load RSA 2048 private key from PEM."""
    pem = (RSA_DIR / "rsa-2048-key.pem").read_bytes()
    return pybergshamra.load_rsa_private_pem(pem)


@pytest.fixture
def rsa_public_key():
    """Load RSA 2048 public key from PEM."""
    pem = (RSA_DIR / "rsa-2048-pubkey.pem").read_bytes()
    return pybergshamra.load_rsa_public_pem(pem)


@pytest.fixture
def rsa_cert_key():
    """Load RSA 2048 certificate from PEM."""
    pem = (RSA_DIR / "rsa-2048-cert.pem").read_bytes()
    return pybergshamra.load_x509_cert_pem(pem)


@pytest.fixture
def ec_p256_private_key():
    """Load EC P-256 private key from PEM."""
    pem = (EC_DIR / "ec-prime256v1-key.pem").read_bytes()
    return pybergshamra.load_ec_p256_private_pem(pem)


@pytest.fixture
def ec_p384_private_key():
    """Load EC P-384 private key from PEM."""
    pem = (EC_DIR / "ec-prime384v1-key.pem").read_bytes()
    return pybergshamra.load_ec_p384_private_pem(pem)


@pytest.fixture
def ec_p521_private_key():
    """Load EC P-521 private key from PEM."""
    pem = (EC_DIR / "ec-prime521v1-key.pem").read_bytes()
    return pybergshamra.load_ec_p521_private_pem(pem)


@pytest.fixture
def hmac_key():
    """Load HMAC key from raw binary."""
    data = (KEYS_DIR / "hmackey.bin").read_bytes()
    return pybergshamra.load_hmac_key(data)


@pytest.fixture
def aes128_keys():
    """Load named AES-128 keys from keys.xml."""
    keys = pybergshamra.load_keys_file(str(KEYS_DIR / "keys.xml"))
    return [k for k in keys if k.name and "aes128" in k.name]


@pytest.fixture
def ca_cert_pem():
    """Read the CA cert PEM bytes."""
    return (KEYS_DIR / "cacert.pem").read_bytes()


@pytest.fixture
def ca_cert_der():
    """Read the CA cert DER bytes."""
    return (KEYS_DIR / "cacert.der").read_bytes()


# ===========================================================================
# 1. Algorithm URI constants
# ===========================================================================


class TestAlgorithmConstants:
    """Test that Algorithm class attributes return correct W3C URIs."""

    def test_sha256_uri(self):
        assert Algorithm.SHA256 == "http://www.w3.org/2001/04/xmlenc#sha256"

    def test_rsa_sha256_uri(self):
        assert (
            Algorithm.RSA_SHA256 == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
        )

    def test_hmac_sha256_uri(self):
        assert (
            Algorithm.HMAC_SHA256
            == "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"
        )

    def test_aes128_cbc_uri(self):
        assert Algorithm.AES128_CBC == "http://www.w3.org/2001/04/xmlenc#aes128-cbc"

    def test_ml_dsa_w3c_identifiers(self):
        """Both the xmlsec and the W3C ML-DSA identifiers are exposed."""
        for size in ("44", "65", "87"):
            xmlsec = getattr(Algorithm, f"ML_DSA_{size}")
            w3c = getattr(Algorithm, f"ML_DSA_{size}_W3C")
            assert xmlsec == (
                f"http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#ml-dsa-{size}"
            )
            assert w3c == f"http://www.w3.org/2026/08/xmldsig-more#ml-dsa-{size}"

    def test_slh_dsa_w3c_identifiers(self):
        """Both the xmlsec and the W3C SLH-DSA SHA2 identifiers are exposed."""
        for name in ("128f", "128s", "192f", "192s", "256f", "256s"):
            xmlsec = getattr(Algorithm, f"SLH_DSA_SHA2_{name.upper()}")
            w3c = getattr(Algorithm, f"SLH_DSA_SHA2_{name.upper()}_W3C")
            assert xmlsec == (
                "http://www.aleksey.com/xmlsec/2025/12/xmldsig-more"
                f"#slh-dsa-sha2-{name}"
            )
            assert w3c == (
                f"http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-{name}"
            )

    def test_c14n_uri(self):
        assert Algorithm.C14N == "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"

    def test_exc_c14n_uri(self):
        assert Algorithm.EXC_C14N == "http://www.w3.org/2001/10/xml-exc-c14n#"

    def test_rsa_pkcs1_uri(self):
        assert Algorithm.RSA_PKCS1 == "http://www.w3.org/2001/04/xmlenc#rsa-1_5"

    def test_eddsa_ed25519_uri(self):
        assert (
            Algorithm.EDDSA_ED25519
            == "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"
        )

    def test_enveloped_signature_uri(self):
        assert (
            Algorithm.ENVELOPED_SIGNATURE
            == "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
        )

    def test_pbkdf2_uri(self):
        assert Algorithm.PBKDF2 == "http://www.w3.org/2009/xmlenc11#pbkdf2"


# ===========================================================================
# 2. Key loading
# ===========================================================================


class TestKeyLoading:
    """Test key loading functions."""

    def test_load_rsa_private_pem(self, rsa_private_key):
        assert rsa_private_key.algorithm_name == "RSA"
        assert rsa_private_key.has_private_key is True

    def test_load_rsa_public_pem(self, rsa_public_key):
        assert rsa_public_key.algorithm_name == "RSA"
        assert rsa_public_key.has_private_key is False

    def test_load_x509_cert_pem(self, rsa_cert_key):
        assert rsa_cert_key.algorithm_name == "RSA"
        # An X509 cert contains a public key, no private
        assert rsa_cert_key.has_private_key is False
        # Should have at least one cert in the chain
        chain = rsa_cert_key.x509_chain
        assert len(chain) >= 1
        assert isinstance(chain[0], bytes)

    def test_load_x509_cert_der(self):
        der = (RSA_DIR / "rsa-2048-cert.der").read_bytes()
        key = pybergshamra.load_x509_cert_der(der)
        assert key.algorithm_name == "RSA"
        assert len(key.x509_chain) >= 1

    def test_load_ec_p256_private(self, ec_p256_private_key):
        assert ec_p256_private_key.algorithm_name == "EC-P256"
        assert ec_p256_private_key.has_private_key is True

    def test_load_ec_p384_private(self, ec_p384_private_key):
        assert ec_p384_private_key.algorithm_name == "EC-P384"
        assert ec_p384_private_key.has_private_key is True

    def test_load_ec_p521_private(self, ec_p521_private_key):
        assert ec_p521_private_key.algorithm_name == "EC-P521"
        assert ec_p521_private_key.has_private_key is True

    def test_load_hmac_key(self, hmac_key):
        assert hmac_key.algorithm_name == "HMAC"
        assert hmac_key.has_private_key is True  # symmetric = always True

    def test_load_aes_key(self):
        # 16 bytes = AES-128
        key = pybergshamra.load_aes_key(b"\x00" * 16)
        assert key.algorithm_name == "AES"
        assert key.has_private_key is True  # symmetric

    def test_load_des3_key(self):
        # 24 bytes = 3DES
        key = pybergshamra.load_des3_key(b"\x00" * 24)
        assert key.algorithm_name == "3DES"
        assert key.has_private_key is True  # symmetric

    def test_load_key_file(self):
        key = pybergshamra.load_key_file(str(RSA_DIR / "rsa-2048-key.pem"))
        assert key.algorithm_name == "RSA"
        assert key.has_private_key is True

    def test_load_key_file_with_password(self):
        key = pybergshamra.load_key_file_with_password(
            str(KEYS_DIR / "cakey.pem"), "secret123"
        )
        assert key.algorithm_name == "RSA"
        assert key.has_private_key is True

    def test_load_pkcs12(self):
        data = (RSA_DIR / "rsa-2048-key.p12").read_bytes()
        key = pybergshamra.load_pkcs12(data, "secret123")
        assert key.algorithm_name == "RSA"
        assert key.has_private_key is True

    def test_parse_pkcs12_contents(self):
        data = (RSA_DIR / "rsa-2048-key.p12").read_bytes()
        contents = pybergshamra.parse_pkcs12(data, "secret123")
        assert len(contents.private_keys) >= 1
        assert len(contents.certificates) >= 1
        assert all(isinstance(k, bytes) and k for k in contents.private_keys)
        assert all(isinstance(c, bytes) and c for c in contents.certificates)
        assert "Pkcs12Contents" in repr(contents)

    def test_parse_pkcs12_wrong_password(self):
        data = (RSA_DIR / "rsa-2048-key.p12").read_bytes()
        with pytest.raises(Exception):
            pybergshamra.parse_pkcs12(data, "wrong-password")

    def test_load_pem_auto_rsa(self):
        pem = (RSA_DIR / "rsa-2048-key.pem").read_bytes()
        key = pybergshamra.load_pem_auto(pem)
        assert key.algorithm_name == "RSA"

    def test_load_pem_auto_with_password(self):
        pem = (KEYS_DIR / "cakey.pem").read_bytes()
        key = pybergshamra.load_pem_auto(pem, password="secret123")
        assert key.algorithm_name == "RSA"

    def test_load_spki_pem(self):
        pem = (RSA_DIR / "rsa-2048-pubkey.pem").read_bytes()
        key = pybergshamra.load_spki_pem(pem)
        assert key.algorithm_name == "RSA"
        assert key.has_private_key is False

    def test_load_spki_der(self):
        der = (RSA_DIR / "rsa-2048-pubkey.der").read_bytes()
        key = pybergshamra.load_spki_der(der)
        assert key.algorithm_name == "RSA"
        assert key.has_private_key is False

    def test_load_key_file_invalid_path(self):
        with pytest.raises(Exception):
            pybergshamra.load_key_file("/nonexistent/path.pem")


# ===========================================================================
# 3. Key properties and methods
# ===========================================================================


class TestKeyProperties:
    """Test Key name, usage, and method accessors."""

    def test_name_get_set(self, rsa_private_key):
        assert rsa_private_key.name is None
        rsa_private_key.name = "my-rsa-key"
        assert rsa_private_key.name == "my-rsa-key"
        rsa_private_key.name = None
        assert rsa_private_key.name is None

    def test_usage_get_set(self, rsa_private_key):
        rsa_private_key.usage = KeyUsage.Sign
        assert rsa_private_key.usage == KeyUsage.Sign
        rsa_private_key.usage = KeyUsage.Any
        assert rsa_private_key.usage == KeyUsage.Any

    def test_key_usage_enum_values(self):
        assert KeyUsage.Sign == KeyUsage.Sign
        assert KeyUsage.Verify != KeyUsage.Sign

    def test_to_spki_der_rsa_public(self, rsa_public_key):
        spki = rsa_public_key.to_spki_der()
        assert spki is not None
        assert isinstance(spki, bytes)
        assert len(spki) > 0

    def test_to_spki_der_hmac_none(self, hmac_key):
        spki = hmac_key.to_spki_der()
        assert spki is None

    def test_symmetric_key_bytes_hmac(self, hmac_key):
        raw = hmac_key.symmetric_key_bytes()
        assert raw is not None
        assert isinstance(raw, bytes)
        assert len(raw) > 0

    def test_symmetric_key_bytes_aes(self):
        data = b"\xab" * 16
        key = pybergshamra.load_aes_key(data)
        raw = key.symmetric_key_bytes()
        assert raw == data

    def test_symmetric_key_bytes_rsa_none(self, rsa_private_key):
        raw = rsa_private_key.symmetric_key_bytes()
        assert raw is None

    def test_ec_public_key_bytes_p256(self, ec_p256_private_key):
        pub_bytes = ec_p256_private_key.ec_public_key_bytes()
        assert pub_bytes is not None
        # P-256 uncompressed point: 1 + 32 + 32 = 65 bytes
        assert len(pub_bytes) == 65
        assert pub_bytes[0] == 0x04  # uncompressed marker

    def test_ec_public_key_bytes_rsa_none(self, rsa_private_key):
        assert rsa_private_key.ec_public_key_bytes() is None

    def test_to_key_value_xml_rsa(self, rsa_public_key):
        xml_str = rsa_public_key.to_key_value_xml()
        assert xml_str is not None
        assert "<ds:RSAKeyValue>" in xml_str
        assert "<ds:Modulus>" in xml_str

    def test_to_key_value_xml_custom_prefix(self, rsa_public_key):
        xml_str = rsa_public_key.to_key_value_xml(prefix="dsig")
        assert xml_str is not None
        assert "<dsig:RSAKeyValue>" in xml_str

    def test_to_key_value_xml_hmac_none(self, hmac_key):
        assert hmac_key.to_key_value_xml() is None

    def test_repr(self, rsa_private_key):
        r = repr(rsa_private_key)
        assert "Key(" in r
        assert "RSA" in r

    def test_has_private_key_symmetric(self):
        """All symmetric keys (HMAC, AES, DES3) should report has_private_key=True."""
        hmac = pybergshamra.load_hmac_key(b"secret")
        assert hmac.has_private_key is True
        aes = pybergshamra.load_aes_key(b"\x00" * 16)
        assert aes.has_private_key is True
        des3 = pybergshamra.load_des3_key(b"\x00" * 24)
        assert des3.has_private_key is True


# ===========================================================================
# 4. X25519 key loading and methods
# ===========================================================================


class TestX25519Keys:
    """Test X25519 key loading and accessor methods."""

    def test_load_x25519_private_raw(self):
        raw = b"\x01" * 32
        key = pybergshamra.load_x25519_private_raw(raw)
        assert key.algorithm_name == "X25519"
        priv_bytes = key.x25519_private_key_bytes()
        assert priv_bytes is not None
        assert len(priv_bytes) == 32

    def test_load_x25519_public_raw(self):
        # A 32-byte public key
        raw = b"\x02" * 32
        key = pybergshamra.load_x25519_public_raw(raw)
        assert key.algorithm_name == "X25519"
        pub_bytes = key.x25519_public_key_bytes()
        assert pub_bytes is not None
        assert len(pub_bytes) == 32

    def test_x25519_rsa_returns_none(self, rsa_private_key):
        assert rsa_private_key.x25519_public_key_bytes() is None
        assert rsa_private_key.x25519_private_key_bytes() is None


# ===========================================================================
# 5. KeysManager
# ===========================================================================


class TestKeysManager:
    """Test KeysManager operations."""

    def test_empty_manager(self):
        mgr = KeysManager()
        assert len(mgr) == 0
        assert not mgr  # __bool__ → False when empty
        assert mgr.first_key() is None

    def test_add_key_and_len(self, rsa_private_key):
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        assert len(mgr) == 1
        assert mgr  # __bool__ → True when non-empty

    def test_first_key(self, rsa_private_key, hmac_key):
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        mgr.add_key(hmac_key)
        first = mgr.first_key()
        assert first is not None
        assert first.algorithm_name == "RSA"

    def test_insert_key_first(self, rsa_private_key, hmac_key):
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        mgr.insert_key_first(hmac_key)
        first = mgr.first_key()
        assert first is not None
        assert first.algorithm_name == "HMAC"

    def test_keys_list(self, rsa_private_key, hmac_key):
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        mgr.add_key(hmac_key)
        all_keys = mgr.keys()
        assert len(all_keys) == 2
        algorithms = {k.algorithm_name for k in all_keys}
        assert "RSA" in algorithms
        assert "HMAC" in algorithms

    def test_find_by_name(self, rsa_private_key):
        mgr = KeysManager()
        rsa_private_key.name = "test-rsa"
        mgr.add_key(rsa_private_key)
        found = mgr.find_by_name("test-rsa")
        assert found is not None
        assert found.algorithm_name == "RSA"
        assert mgr.find_by_name("nonexistent") is None

    def test_find_by_usage(self, rsa_private_key):
        mgr = KeysManager()
        rsa_private_key.usage = KeyUsage.Sign
        mgr.add_key(rsa_private_key)
        found = mgr.find_by_usage(KeyUsage.Sign)
        assert found is not None
        assert mgr.find_by_usage(KeyUsage.Encrypt) is None

    def test_find_rsa(self, rsa_private_key):
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        assert mgr.find_rsa() is not None
        assert mgr.find_hmac() is None

    def test_find_rsa_private(self, rsa_private_key, rsa_public_key):
        mgr = KeysManager()
        mgr.add_key(rsa_public_key)
        mgr.add_key(rsa_private_key)
        found = mgr.find_rsa_private()
        assert found is not None
        assert found.has_private_key is True

    def test_find_hmac(self, hmac_key):
        mgr = KeysManager()
        mgr.add_key(hmac_key)
        assert mgr.find_hmac() is not None

    def test_find_aes_and_aes_by_size(self):
        aes128 = pybergshamra.load_aes_key(b"\x00" * 16)
        aes128.name = "aes-128"
        aes256 = pybergshamra.load_aes_key(b"\x00" * 32)
        aes256.name = "aes-256"
        mgr = KeysManager()
        mgr.add_key(aes128)
        mgr.add_key(aes256)
        assert mgr.find_aes() is not None
        found128 = mgr.find_aes_by_size(16)
        assert found128 is not None
        found256 = mgr.find_aes_by_size(32)
        assert found256 is not None
        assert mgr.find_aes_by_size(24) is None  # no 192-bit key

    def test_find_des3(self):
        des3 = pybergshamra.load_des3_key(b"\x00" * 24)
        mgr = KeysManager()
        mgr.add_key(des3)
        assert mgr.find_des3() is not None

    def test_find_ec_curves(
        self, ec_p256_private_key, ec_p384_private_key, ec_p521_private_key
    ):
        mgr = KeysManager()
        mgr.add_key(ec_p256_private_key)
        mgr.add_key(ec_p384_private_key)
        mgr.add_key(ec_p521_private_key)
        assert mgr.find_ec_p256() is not None
        assert mgr.find_ec_p384() is not None
        assert mgr.find_ec_p521() is not None

    def test_find_x25519(self):
        key = pybergshamra.load_x25519_private_raw(b"\x01" * 32)
        mgr = KeysManager()
        mgr.add_key(key)
        assert mgr.find_x25519() is not None

    def test_find_returns_none_empty(self):
        mgr = KeysManager()
        assert mgr.find_rsa() is None
        assert mgr.find_hmac() is None
        assert mgr.find_aes() is None
        assert mgr.find_des3() is None
        assert mgr.find_ec_p256() is None
        assert mgr.find_ed25519() is None
        assert mgr.find_x25519() is None
        assert mgr.find_pq() is None
        assert mgr.find_dh() is None

    def test_cert_management(self, ca_cert_der):
        mgr = KeysManager()
        assert mgr.has_trusted_certs() is False
        assert mgr.trusted_certs() == []
        assert mgr.untrusted_certs() == []
        assert mgr.crls() == []

        mgr.add_trusted_cert(ca_cert_der)
        assert mgr.has_trusted_certs() is True
        certs = mgr.trusted_certs()
        assert len(certs) == 1
        assert certs[0] == ca_cert_der

        mgr.add_untrusted_cert(ca_cert_der)
        assert len(mgr.untrusted_certs()) == 1

        mgr.add_crl(b"\x00\x01\x02")
        assert len(mgr.crls()) == 1

    def test_repr(self):
        mgr = KeysManager()
        r = repr(mgr)
        assert "KeysManager" in r
        assert "keys=0" in r


# ===========================================================================
# 6. XML key file loading (keys.xml)
# ===========================================================================


    def test_add_keys_appends_in_order(self, rsa_private_key, hmac_key):
        hmac_key.name = "hmac"
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        mgr.add_keys([hmac_key, rsa_private_key])
        assert len(mgr) == 3
        assert [k.algorithm_name for k in mgr.keys()] == ["RSA", "HMAC", "RSA"]

    def test_add_keys_accepts_any_iterable(self, hmac_key):
        mgr = KeysManager()
        mgr.add_keys(())
        assert len(mgr) == 0
        mgr.add_keys(k for k in [hmac_key, hmac_key])
        assert len(mgr) == 2

    def test_add_keys_rejects_non_key_without_partial_insert(self, hmac_key):
        mgr = KeysManager()
        with pytest.raises(TypeError, match="expects Key objects"):
            mgr.add_keys([hmac_key, "not a key"])
        assert len(mgr) == 0

    def test_add_keys_rejects_non_iterable(self, hmac_key):
        mgr = KeysManager()
        with pytest.raises(TypeError):
            mgr.add_keys(hmac_key)
        assert len(mgr) == 0

class TestXmlKeysLoading:
    """Test loading keys from xmlsec keys.xml format."""

    def test_load_keys_file(self):
        keys = pybergshamra.load_keys_file(str(KEYS_DIR / "keys.xml"))
        assert len(keys) > 0
        names = {k.name for k in keys if k.name}
        assert "test-hmac-sha1" in names
        assert "test-aes128" in names
        assert "test-rsa" in names

    def test_parse_keys_xml(self):
        xml = (KEYS_DIR / "keys.xml").read_text()
        keys = pybergshamra.parse_keys_xml(xml)
        assert len(keys) > 0
        names = {k.name for k in keys if k.name}
        assert "test-hmac-sha1" in names

    def test_parse_keys_xml_matches_load_keys_file(self):
        file_keys = pybergshamra.load_keys_file(str(KEYS_DIR / "keys.xml"))
        xml_str = (KEYS_DIR / "keys.xml").read_text()
        parsed_keys = pybergshamra.parse_keys_xml(xml_str)
        assert len(file_keys) == len(parsed_keys)
        file_names = sorted(k.name for k in file_keys if k.name)
        parsed_names = sorted(k.name for k in parsed_keys if k.name)
        assert file_names == parsed_names


# ===========================================================================
# 7. C14N canonicalization
# ===========================================================================


class TestCanonicalization:
    """Test XML canonicalization."""

    def test_c14n_mode_properties(self):
        mode = C14nMode.Inclusive
        assert "c14n" in mode.uri.lower() or "C14N" in mode.uri
        assert mode.with_comments is False
        assert mode.is_exclusive is False

    def test_c14n_mode_with_comments(self):
        mode = C14nMode.InclusiveWithComments
        assert mode.with_comments is True

    def test_c14n_mode_exclusive(self):
        mode = C14nMode.Exclusive
        assert mode.is_exclusive is True
        assert mode.with_comments is False

    def test_c14n_mode_exclusive_with_comments(self):
        mode = C14nMode.ExclusiveWithComments
        assert mode.is_exclusive is True
        assert mode.with_comments is True

    def test_c14n_mode_from_uri(self):
        uri = Algorithm.C14N
        mode = C14nMode.from_uri(uri)
        assert mode is not None
        assert mode == C14nMode.Inclusive

    def test_c14n_mode_from_uri_unknown(self):
        assert C14nMode.from_uri("http://example.com/unknown") is None

    def test_c14n_mode_repr(self):
        r = repr(C14nMode.Inclusive)
        assert "Inclusive" in r

    def test_canonicalize_simple(self):
        xml = "<root><child>hello</child></root>"
        result = pybergshamra.canonicalize(xml, C14nMode.Inclusive)
        assert isinstance(result, bytes)
        assert b"<root>" in result
        assert b"<child>hello</child>" in result

    def test_canonicalize_removes_xml_decl(self):
        xml = '<?xml version="1.0"?><root/>'
        result = pybergshamra.canonicalize(xml, C14nMode.Inclusive)
        assert b"<?xml" not in result
        assert b"<root>" in result

    def test_canonicalize_attribute_ordering(self):
        # C14N sorts attributes lexicographically
        xml = '<root z="1" a="2"/>'
        result = pybergshamra.canonicalize(xml, C14nMode.Inclusive)
        decoded = result.decode("utf-8")
        a_pos = decoded.index('a="2"')
        z_pos = decoded.index('z="1"')
        assert a_pos < z_pos

    def test_canonicalize_exclusive(self):
        xml = '<root xmlns:ns="http://example.com"><child>text</child></root>'
        result = pybergshamra.canonicalize(xml, C14nMode.Exclusive)
        assert isinstance(result, bytes)

    def test_canonicalize_with_comments(self):
        xml = "<root><!-- comment --><child/></root>"
        with_comments = pybergshamra.canonicalize(xml, C14nMode.InclusiveWithComments)
        without_comments = pybergshamra.canonicalize(xml, C14nMode.Inclusive)
        assert b"<!-- comment -->" in with_comments
        assert b"<!-- comment -->" not in without_comments

    def test_canonicalize_subtree(self):
        xml = '<root><child Id="sub1">content</child><other>skip</other></root>'
        result = pybergshamra.canonicalize_subtree(xml, "sub1", C14nMode.Inclusive)
        decoded = result.decode("utf-8")
        assert "content" in decoded
        # The subtree should only be the <child> element
        assert "<other>" not in decoded

    def test_canonicalize_subtree_not_found(self):
        xml = '<root><child Id="sub1">content</child></root>'
        with pytest.raises(ValueError, match="not found"):
            pybergshamra.canonicalize_subtree(xml, "nonexistent", C14nMode.Inclusive)


# ===========================================================================
# 8. DSig — Signature verification
# ===========================================================================


class TestVerification:
    """Test XML Digital Signature verification."""

    def test_verify_valid_saml(self):
        """Verify a self-contained signed SAML response."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True  # skip cert validation (self-signed)
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid is True
        assert bool(result) is True
        assert result.reason is None
        assert result.references is not None
        assert len(result.references) >= 1
        assert result.key_info is not None
        assert result.signature_node_id is not None
        assert isinstance(result.signature_node_id, int)

    def test_verify_result_references(self):
        """Check VerifiedReference properties."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid
        refs = result.references
        assert refs is not None
        for ref in refs:
            assert isinstance(ref, VerifiedReference)
            assert isinstance(ref.uri, str)
            # resolved_node_id may be None for external refs
            assert isinstance(ref.digest_verified, bool)
            r = repr(ref)
            assert "VerifiedReference" in r

    def test_verify_result_digest_verified(self):
        """A validly verified same-document reference reports digest_verified=True."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid
        assert result.references
        # All references in a valid document were cryptographically checked.
        assert all(ref.digest_verified for ref in result.references)

    def test_verify_result_key_info(self):
        """Check VerifiedKeyInfo properties."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid
        ki = result.key_info
        assert ki is not None
        assert isinstance(ki, VerifiedKeyInfo)
        assert isinstance(ki.algorithm, str)
        assert len(ki.algorithm) > 0
        # key_name may or may not be present
        # x509_chain should have the inline cert
        assert len(ki.x509_chain) >= 1
        r = repr(ki)
        assert "VerifiedKeyInfo" in r

    def test_verify_invalid_changed_content(self):
        """Verify fails with tampered content."""
        xml = (SIGNED_DIR / "invalid-signature-changed-content.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid is False
        assert bool(result) is False
        assert result.reason is not None
        assert len(result.reason) > 0
        assert result.references is None
        assert result.key_info is None
        assert result.signature_node_id is None

    def test_verify_invalid_signature_value(self):
        """Verify fails with tampered signature value."""
        xml = (SIGNED_DIR / "invalid-signature-signature-value.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid is False

    def test_verify_result_repr(self):
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        r = repr(result)
        assert "VerifyResult" in r

    def test_verify_result_bool(self):
        """Test that VerifyResult supports `if result:` idiom."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        # Should work as a boolean
        if result:
            pass  # valid
        else:
            pytest.fail("VerifyResult should be truthy for valid signature")

    def test_verify_reference_coverage_flags(self):
        """A valid same-document signature reports full local digest coverage."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid
        assert result.all_reference_digests_verified is True
        assert result.has_unverified_references is False

    def test_invalid_result_coverage_flags(self):
        """Coverage flags are both False for an invalid result."""
        xml = (SIGNED_DIR / "invalid-signature-changed-content.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        result = pybergshamra.verify(ctx, xml)
        assert result.is_valid is False
        assert result.all_reference_digests_verified is False
        assert result.has_unverified_references is False

    def test_verify_all_valid_saml(self):
        """verify_all returns one VerifyResult per signature in the document."""
        xml = (SIGNED_DIR / "valid-saml.xml").read_text()
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        ctx.insecure = True
        ctx.skip_time_checks = True
        results = pybergshamra.verify_all(ctx, xml)
        assert isinstance(results, list)
        assert len(results) >= 1
        assert all(isinstance(r, VerifyResult) for r in results)
        assert all(r.is_valid for r in results)

    def test_verify_all_no_signature_raises(self):
        """verify_all raises a document-level error when no Signature is present."""
        mgr = KeysManager()
        ctx = DsigContext(mgr)
        with pytest.raises(pybergshamra.BergshamraError):
            pybergshamra.verify_all(ctx, "<root><child/></root>")


# ===========================================================================
# 9. DSig — Signing
# ===========================================================================


class TestSigning:
    """Test XML Digital Signature signing."""

    def test_sign_rsa(self):
        """Sign a template with RSA key."""
        template = (DSIG_DIR / "enveloping-sha256-rsa-sha256.tmpl").read_text()
        pem = (RSA_DIR / "rsa-2048-key.pem").read_bytes()
        key = pybergshamra.load_key_file(str(RSA_DIR / "rsa-2048-key.pem"))
        key.name = "TestKeyName-rsa-2048"

        cert_pem = (RSA_DIR / "rsa-2048-cert.pem").read_bytes()
        cert_key = pybergshamra.load_x509_cert_pem(cert_pem)

        mgr = KeysManager()
        mgr.add_key(key)
        mgr.add_key(cert_key)
        ctx = DsigContext(mgr)
        signed_xml = pybergshamra.sign(ctx, template)
        assert isinstance(signed_xml, str)
        assert "<SignatureValue>" in signed_xml
        assert "<DigestValue>" in signed_xml
        # The SignatureValue should no longer be empty
        # Extract content between tags
        sv_start = signed_xml.index("<SignatureValue>") + len("<SignatureValue>")
        sv_end = signed_xml.index("</SignatureValue>")
        sv_content = signed_xml[sv_start:sv_end].strip()
        assert len(sv_content) > 0

    def test_sign_hmac(self):
        """Sign a template with HMAC key."""
        template = (DSIG_DIR / "enveloping-sha256-hmac-sha256.tmpl").read_text()
        hmac_data = (KEYS_DIR / "hmackey.bin").read_bytes()
        key = pybergshamra.load_hmac_key(hmac_data)
        key.name = "TeskKeyName-Hmac"

        mgr = KeysManager()
        mgr.add_key(key)
        ctx = DsigContext(mgr)
        signed_xml = pybergshamra.sign(ctx, template)
        assert "<SignatureValue>" in signed_xml

    def test_sign_then_verify_rsa(self):
        """Sign and then verify round-trip with RSA."""
        template = (DSIG_DIR / "enveloping-sha256-rsa-sha256.tmpl").read_text()
        key = pybergshamra.load_key_file(str(RSA_DIR / "rsa-2048-key.pem"))
        key.name = "TestKeyName-rsa-2048"

        cert_pem = (RSA_DIR / "rsa-2048-cert.pem").read_bytes()
        cert_key = pybergshamra.load_x509_cert_pem(cert_pem)

        mgr = KeysManager()
        mgr.add_key(key)
        mgr.add_key(cert_key)
        ctx = DsigContext(mgr)

        # Sign
        signed_xml = pybergshamra.sign(ctx, template)

        # Verify
        verify_mgr = KeysManager()
        verify_mgr.add_key(key)
        verify_mgr.add_key(cert_key)
        verify_ctx = DsigContext(verify_mgr, secure_defaults=False)
        verify_ctx.insecure = True
        verify_ctx.skip_time_checks = True
        result = pybergshamra.verify(verify_ctx, signed_xml)
        assert result.is_valid, f"Verification failed: {result.reason}"

    def test_sign_then_verify_hmac(self):
        """Sign and then verify round-trip with HMAC."""
        template = (DSIG_DIR / "enveloping-sha256-hmac-sha256.tmpl").read_text()
        hmac_data = (KEYS_DIR / "hmackey.bin").read_bytes()
        key = pybergshamra.load_hmac_key(hmac_data)
        key.name = "TeskKeyName-Hmac"

        mgr = KeysManager()
        mgr.add_key(key)
        ctx = DsigContext(mgr)

        # Sign
        signed_xml = pybergshamra.sign(ctx, template)

        # Verify — reuse same key
        verify_mgr = KeysManager()
        verify_key = pybergshamra.load_hmac_key(hmac_data)
        verify_key.name = "TeskKeyName-Hmac"
        verify_mgr.add_key(verify_key)
        verify_ctx = DsigContext(verify_mgr, secure_defaults=False)
        result = pybergshamra.verify(verify_ctx, signed_xml)
        assert result.is_valid, f"Verification failed: {result.reason}"


# ===========================================================================
# 10. DsigContext properties
# ===========================================================================


class TestDsigContext:
    """Test DsigContext property getters/setters."""

    def test_default_values(self):
        mgr = KeysManager()
        ctx = DsigContext(mgr)
        assert ctx.debug is False
        assert ctx.insecure is False
        assert ctx.verify_keys is False
        assert ctx.verification_time is None
        assert ctx.skip_time_checks is False
        assert ctx.enabled_key_data_x509 is False
        assert ctx.trusted_keys_only is True
        assert ctx.strict_verification is True
        assert ctx.hmac_min_out_len == 160
        assert ctx.require_reference_digests is True
        assert ctx.base_dir is None

    def test_keyword_only_secure_default_opt_out(self):
        mgr = KeysManager()
        ctx = DsigContext(mgr, secure_defaults=False)
        assert ctx.trusted_keys_only is False
        assert ctx.strict_verification is False
        assert ctx.hmac_min_out_len == 0
        assert ctx.require_reference_digests is True

    def test_secure_default_opt_out_is_keyword_only(self):
        mgr = KeysManager()
        with pytest.raises(TypeError):
            DsigContext(mgr, False)

    def test_keyword_only_individual_security_overrides(self):
        mgr = KeysManager()
        ctx = DsigContext(
            mgr,
            trusted_keys_only=False,
            strict_verification=False,
            hmac_min_out_len=96,
            require_reference_digests=False,
        )
        assert ctx.trusted_keys_only is False
        assert ctx.strict_verification is False
        assert ctx.hmac_min_out_len == 96
        assert ctx.require_reference_digests is False

    def test_set_properties(self):
        mgr = KeysManager()
        ctx = DsigContext(mgr)
        ctx.debug = True
        assert ctx.debug is True
        ctx.insecure = True
        assert ctx.insecure is True
        ctx.verify_keys = True
        assert ctx.verify_keys is True
        ctx.verification_time = "2024-01-01+00:00:00"
        assert ctx.verification_time == "2024-01-01+00:00:00"
        ctx.skip_time_checks = True
        assert ctx.skip_time_checks is True
        ctx.enabled_key_data_x509 = True
        assert ctx.enabled_key_data_x509 is True
        ctx.trusted_keys_only = True
        assert ctx.trusted_keys_only is True
        ctx.strict_verification = True
        assert ctx.strict_verification is True
        ctx.hmac_min_out_len = 128
        assert ctx.hmac_min_out_len == 128
        ctx.require_reference_digests = False
        assert ctx.require_reference_digests is False
        ctx.base_dir = "/tmp"
        assert ctx.base_dir == "/tmp"

    def test_add_id_attr(self):
        mgr = KeysManager()
        ctx = DsigContext(mgr)
        ctx.add_id_attr("CustomId")
        # No direct way to verify, but it should not raise

    def test_add_url_map(self):
        mgr = KeysManager()
        ctx = DsigContext(mgr)
        ctx.add_url_map("http://example.com/data", "/tmp/data.xml")

    def test_secure_profile_defaults(self):
        """DsigContext.secure() sets the secure-by-default profile."""
        mgr = KeysManager()
        ctx = DsigContext.secure(mgr)
        assert ctx.trusted_keys_only is True
        assert ctx.strict_verification is True
        assert ctx.hmac_min_out_len == 160
        assert ctx.require_reference_digests is True

    def test_permissive_profile_matches_keyword_opt_out(self):
        """DsigContext.permissive() equals secure_defaults=False."""
        mgr = KeysManager()
        permissive = DsigContext.permissive(mgr)
        opt_out = DsigContext(mgr, secure_defaults=False)
        assert permissive.trusted_keys_only is opt_out.trusted_keys_only is False
        assert permissive.strict_verification is opt_out.strict_verification is False
        assert permissive.hmac_min_out_len == opt_out.hmac_min_out_len == 0
        assert permissive.require_reference_digests is opt_out.require_reference_digests is True


# ===========================================================================
# 11. XML Encryption
# ===========================================================================


class TestEncryption:
    """Test XML Encryption encrypt/decrypt."""

    def test_encrypt_decrypt_roundtrip(self):
        """Encrypt data with AES-128-CBC template, then decrypt."""
        # Load AES-128 key from keys.xml
        keys = pybergshamra.load_keys_file(str(KEYS_DIR / "keys.xml"))
        aes_key = None
        for k in keys:
            if k.name == "test-aes128":
                aes_key = k
                break
        assert aes_key is not None, "Could not find test-aes128 key"

        template = (ENC_DIR / "enc-aes128cbc-keyname.tmpl").read_text()
        plaintext = b"AES 128 test"

        # Encrypt
        enc_mgr = KeysManager()
        enc_mgr.add_key(aes_key)
        enc_ctx = EncContext(enc_mgr)
        encrypted_xml = pybergshamra.encrypt(enc_ctx, template, plaintext)
        assert isinstance(encrypted_xml, str)
        assert "<CipherValue>" in encrypted_xml

        # Decrypt
        dec_mgr = KeysManager()
        # Create a fresh copy of the key for decrypt
        dec_keys = pybergshamra.load_keys_file(str(KEYS_DIR / "keys.xml"))
        for k in dec_keys:
            if k.name == "test-aes128":
                dec_mgr.add_key(k)
                break
        dec_ctx = EncContext(dec_mgr)
        decrypted = pybergshamra.decrypt_to_bytes(dec_ctx, encrypted_xml)
        assert decrypted == plaintext

    def test_decrypt_existing(self):
        """Decrypt a pre-encrypted file."""
        encrypted_xml = (ENC_DIR / "enc-aes128cbc-keyname.xml").read_text()
        keys = pybergshamra.load_keys_file(str(KEYS_DIR / "keys.xml"))
        mgr = KeysManager()
        for k in keys:
            if k.name == "test-aes128":
                mgr.add_key(k)
                break
        ctx = EncContext(mgr)
        decrypted = pybergshamra.decrypt_to_bytes(ctx, encrypted_xml)
        assert decrypted == b"AES 128 test"

    def test_enc_context_properties(self):
        mgr = KeysManager()
        ctx = EncContext(mgr)
        assert ctx.disable_cipher_reference is False
        ctx.disable_cipher_reference = True
        assert ctx.disable_cipher_reference is True

    def test_enc_context_add_id_attr(self):
        mgr = KeysManager()
        ctx = EncContext(mgr)
        ctx.add_id_attr("CustomId")  # Should not raise


# ===========================================================================
# 12. Crypto primitives — digest
# ===========================================================================


class TestDigest:
    """Test the digest() function."""

    def test_sha256_known_value(self):
        data = b"hello"
        result = pybergshamra.digest(Algorithm.SHA256, data)
        expected = hashlib.sha256(data).digest()
        assert result == expected

    def test_sha1_known_value(self):
        data = b"test data"
        result = pybergshamra.digest(Algorithm.SHA1, data)
        expected = hashlib.sha1(data).digest()
        assert result == expected

    def test_sha384(self):
        data = b"some data"
        result = pybergshamra.digest(Algorithm.SHA384, data)
        expected = hashlib.sha384(data).digest()
        assert result == expected

    def test_sha512(self):
        data = b"more data"
        result = pybergshamra.digest(Algorithm.SHA512, data)
        expected = hashlib.sha512(data).digest()
        assert result == expected

    def test_digest_empty_data(self):
        result = pybergshamra.digest(Algorithm.SHA256, b"")
        expected = hashlib.sha256(b"").digest()
        assert result == expected

    def test_digest_invalid_algorithm(self):
        with pytest.raises(Exception):
            pybergshamra.digest("http://example.com/invalid", b"data")


# ===========================================================================
# 13. Crypto primitives — KDFs
# ===========================================================================


class TestKDFs:
    """Test PBKDF2, HKDF, and ConcatKDF."""

    def test_pbkdf2_derive(self):
        """PBKDF2 with HMAC-SHA256, 32-byte output."""
        password = b"password"
        salt = b"saltsalt"  # >= 8 bytes (RFC 8018 minimum)
        result = pybergshamra.pbkdf2_derive(
            password=password,
            salt=salt,
            iteration_count=4096,
            key_length=32,
            prf_uri=Algorithm.HMAC_SHA256,
        )
        assert isinstance(result, bytes)
        assert len(result) == 32

    def test_pbkdf2_deterministic(self):
        """Same inputs produce same output."""
        r1 = pybergshamra.pbkdf2_derive(b"pw", b"saltsalt", 1000, 16, Algorithm.HMAC_SHA256)
        r2 = pybergshamra.pbkdf2_derive(b"pw", b"saltsalt", 1000, 16, Algorithm.HMAC_SHA256)
        assert r1 == r2

    def test_hkdf_derive(self):
        """HKDF basic derivation."""
        ikm = b"\x0b" * 22
        result = pybergshamra.hkdf_derive(
            shared_secret=ikm,
            key_length=32,
            prf_uri=Algorithm.HMAC_SHA256,
        )
        assert isinstance(result, bytes)
        assert len(result) == 32

    def test_hkdf_with_salt_and_info(self):
        ikm = b"shared_secret_material"
        salt = b"salt_value"
        info = b"context_info"
        result = pybergshamra.hkdf_derive(
            shared_secret=ikm,
            key_length=16,
            prf_uri=Algorithm.HMAC_SHA256,
            salt=salt,
            info=info,
        )
        assert len(result) == 16

    def test_concat_kdf(self):
        """ConcatKDF basic derivation."""
        shared_secret = b"\x01\x02\x03\x04" * 8
        result = pybergshamra.concat_kdf(
            shared_secret=shared_secret,
            key_length=16,
            digest_uri=Algorithm.SHA256,
        )
        assert isinstance(result, bytes)
        assert len(result) == 16

    def test_concat_kdf_deterministic(self):
        ss = b"secret" * 4
        r1 = pybergshamra.concat_kdf(ss, 32, Algorithm.SHA256)
        r2 = pybergshamra.concat_kdf(ss, 32, Algorithm.SHA256)
        assert r1 == r2


# ===========================================================================
# 14. X509 certificate chain validation
# ===========================================================================


class TestCertValidation:
    """Test validate_cert_chain function."""

    def test_self_signed_with_skip_time(self, ca_cert_der):
        """A self-signed CA cert validates against itself with time checks skipped."""
        pybergshamra.validate_cert_chain(
            leaf_der=ca_cert_der,
            trusted_certs=[ca_cert_der],
            skip_time_checks=True,
        )
        # Should not raise

    def test_invalid_chain_raises(self):
        """Random bytes as leaf cert should raise CertificateError."""
        with pytest.raises(Exception):
            pybergshamra.validate_cert_chain(
                leaf_der=b"\x00\x01\x02\x03",
                trusted_certs=[],
            )

    def test_leaf_without_trusted_raises(self, ca_cert_der):
        """Valid cert but no trusted roots should raise."""
        # Load the RSA cert (which is signed by CA)
        rsa_cert_der = (RSA_DIR / "rsa-2048-cert.der").read_bytes()
        with pytest.raises(Exception):
            pybergshamra.validate_cert_chain(
                leaf_der=rsa_cert_der,
                trusted_certs=[],
                skip_time_checks=True,
            )


# ===========================================================================
# 15. X509 KeyInfo builders
# ===========================================================================


class TestKeyInfoBuilders:
    """Test build_x509_key_info and build_x509_key_info_from_der."""

    def test_build_from_der(self, ca_cert_der):
        xml_str = pybergshamra.build_x509_key_info_from_der([ca_cert_der])
        assert "<ds:KeyInfo" in xml_str
        assert "<ds:X509Data>" in xml_str
        assert "<ds:X509Certificate>" in xml_str

    def test_build_from_b64(self):
        import base64

        cert_der = (RSA_DIR / "rsa-2048-cert.der").read_bytes()
        cert_b64 = base64.b64encode(cert_der).decode("ascii")
        xml_str = pybergshamra.build_x509_key_info([cert_b64])
        assert "<ds:KeyInfo" in xml_str
        assert "<ds:X509Certificate>" in xml_str

    def test_build_multiple_certs(self, ca_cert_der):
        rsa_cert_der = (RSA_DIR / "rsa-2048-cert.der").read_bytes()
        xml_str = pybergshamra.build_x509_key_info_from_der([rsa_cert_der, ca_cert_der])
        # Should contain two X509Certificate elements
        count = xml_str.count("<ds:X509Certificate>")
        assert count == 2


# ===========================================================================
# 16. Exception hierarchy
# ===========================================================================


class TestExceptions:
    """Test exception class hierarchy."""

    def test_exception_hierarchy(self):
        assert issubclass(XmlError, BergshamraError)
        assert issubclass(CryptoError, BergshamraError)
        assert issubclass(KeyLoadError, BergshamraError)
        assert issubclass(pybergshamra.AlgorithmError, BergshamraError)
        assert issubclass(EncryptionError, BergshamraError)
        assert issubclass(CertificateError, BergshamraError)

    def test_bergshamra_error_is_exception(self):
        assert issubclass(BergshamraError, Exception)

    def test_can_catch_base(self):
        """Specific exceptions should be catchable as BergshamraError."""
        with pytest.raises(BergshamraError):
            # Invalid XML should raise XmlError (subclass of BergshamraError)
            mgr = KeysManager()
            ctx = DsigContext(mgr)
            pybergshamra.verify(ctx, "not valid xml <")


# ===========================================================================
# 17. Ed25519 key loading
# ===========================================================================


class TestEd25519Keys:
    """Test Ed25519 key loading (no files on disk; use DER constants)."""

    # Ed25519 private key PKCS#8 DER (from RFC 8410 / IETF test vectors)
    # This is a minimal 48-byte PKCS#8 wrapper around a 32-byte private key
    ED25519_PKCS8_DER = bytes.fromhex(
        "302e020100300506032b657004220420"
        "d4ee72dbf913584ad5b6d8f1f769f8ad"
        "3afe7c28cbf1d4fbe097a88f44755842"
    )

    # Corresponding Ed25519 public key SPKI DER
    ED25519_SPKI_DER = bytes.fromhex(
        "302a300506032b6570032100"
        "19bf44096984cdfe8541bac167dc3b96"
        "c85086aa30b6b6cb0c5c38ad703166e1"
    )

    def test_load_ed25519_private(self):
        key = pybergshamra.load_ed25519_private_pkcs8_der(self.ED25519_PKCS8_DER)
        assert key.algorithm_name == "Ed25519"
        assert key.has_private_key is True

    def test_load_ed25519_public(self):
        key = pybergshamra.load_ed25519_public_spki_der(self.ED25519_SPKI_DER)
        assert key.algorithm_name == "Ed25519"
        assert key.has_private_key is False

    def test_find_ed25519_in_manager(self):
        key = pybergshamra.load_ed25519_private_pkcs8_der(self.ED25519_PKCS8_DER)
        mgr = KeysManager()
        mgr.add_key(key)
        found = mgr.find_ed25519()
        assert found is not None
        assert found.algorithm_name == "Ed25519"


# ===========================================================================
# 18. Comprehensive C14nMode enum
# ===========================================================================


class TestC14nModeComprehensive:
    """Test all 6 C14N modes."""

    @pytest.mark.parametrize(
        "mode,expected_exclusive,expected_comments",
        [
            (C14nMode.Inclusive, False, False),
            (C14nMode.InclusiveWithComments, False, True),
            (C14nMode.Inclusive11, False, False),
            (C14nMode.Inclusive11WithComments, False, True),
            (C14nMode.Exclusive, True, False),
            (C14nMode.ExclusiveWithComments, True, True),
        ],
    )
    def test_mode_properties(self, mode, expected_exclusive, expected_comments):
        assert mode.is_exclusive == expected_exclusive
        assert mode.with_comments == expected_comments
        assert isinstance(mode.uri, str)
        assert len(mode.uri) > 0

    def test_from_uri_roundtrip(self):
        for mode in [
            C14nMode.Inclusive,
            C14nMode.InclusiveWithComments,
            C14nMode.Exclusive,
            C14nMode.ExclusiveWithComments,
        ]:
            uri = mode.uri
            recovered = C14nMode.from_uri(uri)
            assert recovered is not None
            assert recovered == mode


# ===========================================================================
# 19. Smoke tests — basic import and instantiation
# ===========================================================================


class TestSmoke:
    """Basic smoke tests for module import and class creation."""

    def test_import(self):
        import pybergshamra

        assert hasattr(pybergshamra, "verify")
        assert hasattr(pybergshamra, "sign")
        assert hasattr(pybergshamra, "encrypt")
        assert hasattr(pybergshamra, "decrypt")
        assert hasattr(pybergshamra, "canonicalize")
        assert hasattr(pybergshamra, "digest")

    def test_keys_manager_creation(self):
        mgr = KeysManager()
        assert len(mgr) == 0

    def test_dsig_context_creation(self):
        mgr = KeysManager()
        ctx = DsigContext(mgr)
        assert ctx.debug is False

    def test_enc_context_creation(self):
        mgr = KeysManager()
        ctx = EncContext(mgr)
        assert ctx.disable_cipher_reference is False


class TestSignEnveloped:
    """High-level enveloped signing helper (sign_enveloped)."""

    DOC = (
        '<md:EntitiesDescriptor ID="ABC123" '
        'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">'
        '<md:EntityDescriptor entityID="https://idp.example.org"/>'
        '</md:EntitiesDescriptor>'
    )

    def _ctx(self):
        key = pybergshamra.load_key_file(str(RSA_DIR / "rsa-2048-key.pem"))
        key.name = "signer"
        mgr = KeysManager()
        mgr.add_key(key)
        return DsigContext(mgr)

    def _verify_ctx(self):
        cert_pem = (RSA_DIR / "rsa-2048-cert.pem").read_bytes()
        cert_key = pybergshamra.load_x509_cert_pem(cert_pem)
        mgr = KeysManager()
        mgr.add_key(cert_key)
        ctx = DsigContext(mgr)
        ctx.insecure = True
        ctx.skip_time_checks = True
        return ctx

    def test_sign_enveloped_reference_id_roundtrip(self):
        cert_pem = (RSA_DIR / "rsa-2048-cert.pem").read_text()
        signed = pybergshamra.sign_enveloped(
            self._ctx(), self.DOC, reference_id="ABC123", cert_pem=cert_pem
        )
        assert signed.index("<ds:Signature") < signed.index("<md:EntityDescriptor")
        assert "X509Certificate" in signed
        res = pybergshamra.verify(self._verify_ctx(), signed)
        assert res.is_valid
        assert [r.uri for r in res.references] == ["#ABC123"]

    def test_sign_enveloped_whole_document(self):
        signed = pybergshamra.sign_enveloped(self._ctx(), self.DOC)
        assert pybergshamra.verify(self._verify_ctx(), signed).is_valid

    def test_sign_and_verify_pyuppsala_document_in_place(self):
        Document = pyuppsala.Document

        document = Document(self.DOC)
        old_root = document.document_element
        result = pybergshamra.sign_enveloped_document(
            self._ctx(), document, reference_id="ABC123"
        )

        assert result is None
        assert old_root.parent.kind == "document"
        assert old_root.tag.local_name == "EntitiesDescriptor"
        signed = document.to_xml()
        assert signed.index("<ds:Signature") < signed.index("<md:EntityDescriptor")
        assert pybergshamra.sign_document(self._ctx(), document) is None
        verification = pybergshamra.verify_document(self._verify_ctx(), document)
        assert verification.is_valid
        assert [reference.uri for reference in verification.references] == ["#ABC123"]
        assert pybergshamra.verify(self._verify_ctx(), signed).is_valid

    def test_signing_native_etree_document_updates_existing_root_proxy(self):
        root = pyuppsala.etree.fromstring(self.DOC)
        document = pyuppsala.etree.native_document(root)

        pybergshamra.sign_enveloped_document(
            self._ctx(), document, reference_id="ABC123"
        )

        signed = pyuppsala.etree.tostring(root, encoding="unicode")
        assert "<ds:Signature" in signed
        assert pybergshamra.verify(self._verify_ctx(), signed).is_valid

    def test_signing_pyuppsala_document_preserves_doctype(self):
        Document = pyuppsala.Document
        doctype = '<!DOCTYPE md:EntitiesDescriptor SYSTEM "metadata.dtd">'
        document = Document(f"{doctype}{self.DOC}")

        pybergshamra.sign_enveloped_document(
            self._ctx(), document, reference_id="ABC123"
        )

        assert document.doctype == doctype
        signed = document.to_xml_with_options(include_doctype=True)
        assert signed.startswith(doctype)
        assert pybergshamra.verify_document(self._verify_ctx(), document).is_valid

    def test_failed_document_signing_leaves_document_unchanged(self):
        Document = pyuppsala.Document
        document = Document(self.DOC)
        before = document.to_xml_with_options(include_doctype=True)

        with pytest.raises(pybergshamra.BergshamraError):
            pybergshamra.sign_enveloped_document(
                self._ctx(), document, reference_id="missing-id"
            )

        assert document.to_xml_with_options(include_doctype=True) == before

    def test_verify_all_pyuppsala_document(self):
        Document = pyuppsala.Document

        document = Document(self.DOC)
        pybergshamra.sign_enveloped_document(self._ctx(), document)

        results = pybergshamra.verify_all_document(self._verify_ctx(), document)
        assert len(results) == 1
        assert results[0].is_valid

    def _sign_concurrently(self, document, workers=4):
        import threading

        ctx = self._ctx()
        barrier = threading.Barrier(workers)
        errors = []

        def worker():
            try:
                barrier.wait()
                pybergshamra.sign_enveloped_document(
                    ctx, document, reference_id="ABC123"
                )
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert errors == []

    def _wide_document(self):
        entities = "".join(
            f'<md:EntityDescriptor entityID="https://e{i}.example.org"/>'
            for i in range(200)
        )
        return pyuppsala.Document(
            '<md:EntitiesDescriptor ID="ABC123" '
            'xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">'
            f"{entities}</md:EntitiesDescriptor>"
        )

    def test_sign_enveloped_document_serializes_concurrent_signers(self):
        # Regression: two threads signing the same document could both snapshot
        # the unsigned XML while the GIL was released and both splice their
        # signature in. Each enveloped signature excludes only itself, so the
        # newest signature did not cover the others and nothing verified.
        # pybergshamra now holds the document for the whole snapshot/sign/
        # update sequence: every signature is spliced over the document as the
        # previous signer left it, so the newest one (first in document order)
        # covers all the others and verifies. Earlier ones are invalidated by
        # the later splices, which is inherent to stacking enveloped
        # signatures on one element and not what this test is about.
        document = self._wide_document()
        workers = 4
        self._sign_concurrently(document, workers)

        results = pybergshamra.verify_all_document(self._verify_ctx(), document)
        assert len(results) == workers
        assert results[0].is_valid, results[0].reason
        signed = document.to_xml()
        assert len(re.findall(r"<ds:Signature[\s>]", signed)) == workers
        assert pybergshamra.verify(self._verify_ctx(), signed).is_valid

    def test_sign_enveloped_document_serializes_concurrent_replacement_path(self):
        # Same race on the whole-document replacement path (no fragment hook):
        # an unsynchronized second signer replaced the document with its own
        # result and silently dropped the first signature. With the document
        # held per signer every signature survives and the newest verifies.
        inner = self._wide_document()

        class NoFragmentHook:
            def __getattr__(self, name):
                if name == "_prepend_fragment_xml":
                    raise AttributeError(name)
                return getattr(inner, name)

        document = NoFragmentHook()
        workers = 4
        self._sign_concurrently(document, workers)

        signed = inner.to_xml()
        assert len(re.findall(r"<ds:Signature[\s>]", signed)) == workers
        results = pybergshamra.verify_all(self._verify_ctx(), signed)
        assert len(results) == workers
        assert results[0].is_valid, results[0].reason

    def test_sign_enveloped_document_ignores_non_callable_fragment_hook(self):
        # Regression: an adapter exposing `_prepend_fragment_xml = None` next to
        # a working `_replace_xml` selected the fragment path, computed the
        # signature, and then raised TypeError calling None, wasting a possibly
        # HSM-backed signing operation. Only a callable hook selects the
        # fragment path; anything else uses whole-document replacement.
        inner = pyuppsala.Document(self.DOC)
        replace_calls = []

        class NoneFragmentHook:
            _prepend_fragment_xml = None

            def __getattr__(self, name):
                return getattr(inner, name)

            def _replace_xml(self, xml):
                replace_calls.append(xml)
                return inner._replace_xml(xml)

        pybergshamra.sign_enveloped_document(
            self._ctx(), NoneFragmentHook(), reference_id="ABC123"
        )
        assert len(replace_calls) == 1
        assert pybergshamra.verify_document(self._verify_ctx(), inner).is_valid

    def test_sign_enveloped_document_splices_fragment_and_keeps_proxies(self):
        # With pyuppsala >= 0.13 only the <ds:Signature> fragment is spliced in;
        # existing element proxies stay valid and the result verifies both as a
        # document and as serialized text. pyuppsala 0.12 has no fragment hook,
        # so the whole document is replaced and proxies are rebuilt; the result
        # must still be the same signed tree, only the identity check is
        # specific to the splice path.
        root = pyuppsala.etree.fromstring(self.DOC)
        document = pyuppsala.etree.native_document(root)
        first_child_before = root[0]
        splices_fragment = hasattr(document, "_prepend_fragment_xml")
        pybergshamra.sign_enveloped_document(
            self._ctx(), document, reference_id="ABC123"
        )
        assert root[0].tag == "{http://www.w3.org/2000/09/xmldsig#}Signature"
        assert root[1].tag == first_child_before.tag
        assert root[1].get("entityID") == first_child_before.get("entityID")
        if splices_fragment:
            assert root[1] is first_child_before
        assert pybergshamra.verify_document(self._verify_ctx(), document).is_valid
        signed = pyuppsala.etree.tostring(root, encoding="unicode")
        assert pybergshamra.verify(self._verify_ctx(), signed).is_valid
        if hasattr(document, "_prepend_fragment_xml"):
            # The fragment path never calls the whole-document replacement hook.
            calls = []
            document2 = pyuppsala.Document(self.DOC)
            original = document2._replace_xml

            class Spy:
                def __getattr__(self, name):
                    return getattr(document2, name)

                def _replace_xml(self, xml):
                    calls.append(xml)
                    return original(xml)

            pybergshamra.sign_enveloped_document(self._ctx(), Spy(), reference_id="ABC123")
            assert calls == []
            assert pybergshamra.verify_document(self._verify_ctx(), document2).is_valid

    def test_document_api_rejects_non_pyuppsala_object(self):
        with pytest.raises(TypeError, match="pyuppsala.Document"):
            pybergshamra.verify_document(self._verify_ctx(), self.DOC)

    @pytest.mark.parametrize(
        "signer",
        [pybergshamra.sign_document, pybergshamra.sign_enveloped_document],
    )
    def test_document_signers_preflight_owned_xml_replacement(self, signer):
        class DocumentWithoutReplacement:
            def to_xml_with_options(self, *, include_doctype):
                assert include_doctype is True
                return "not XML"

        # The missing hook must be reported before parsing or signing. This is
        # important for signers backed by an externally observable HSM call.
        with pytest.raises(TypeError, match="owned XML replacement support"):
            signer(self._ctx(), DocumentWithoutReplacement())

    def test_sign_enveloped_tamper_detected(self):
        cert_pem = (RSA_DIR / "rsa-2048-cert.pem").read_text()
        signed = pybergshamra.sign_enveloped(
            self._ctx(), self.DOC, reference_id="ABC123", cert_pem=cert_pem
        )
        tampered = signed.replace("idp.example.org", "evil.example.org")
        assert not pybergshamra.verify(self._verify_ctx(), tampered).is_valid

    def test_sign_enveloped_rejects_unknown_algorithm(self):
        with pytest.raises(pybergshamra.BergshamraError):
            pybergshamra.sign_enveloped(
                self._ctx(),
                self.DOC,
                signature_method='urn:bogus" /><x:Injected',
            )

    def test_sign_enveloped_rejects_non_base64_certificate_body(self):
        bad_cert = (
            "-----BEGIN CERTIFICATE-----\n"
            'MIIB</ds:X509Certificate><ds:Object>bad</ds:Object>\n'
            "-----END CERTIFICATE-----\n"
        )
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(self._ctx(), self.DOC, cert_pem=bad_cert)

    def test_sign_enveloped_rejects_non_certificate_pem_text(self):
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(
                self._ctx(),
                self.DOC,
                cert_pem="<ds:Object>not a certificate</ds:Object>",
            )

    def test_sign_enveloped_rejects_bad_base64_padding(self):
        # Valid base64 alphabet but a non-multiple-of-4 length / bad padding:
        # the body must be actually decoded, not just alphabet-checked.
        bad_cert = (
            "-----BEGIN CERTIFICATE-----\n"
            "MIIBIjANBg=A\n"  # stray '=' mid-stream, invalid base64
            "-----END CERTIFICATE-----\n"
        )
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(self._ctx(), self.DOC, cert_pem=bad_cert)

    def test_sign_enveloped_rejects_self_closing_root(self):
        # A self-closing root cannot host a signature child. Whitespace before
        # the "/>" must be handled too.
        for doc in ('<root ID="X"/>', '<root ID="X" />'):
            with pytest.raises(pybergshamra.BergshamraError):
                pybergshamra.sign_enveloped(self._ctx(), doc, reference_id="X")

    def test_sign_enveloped_empty_root_signs_before_end_tag(self):
        doc = '<root ID="X"></root>'
        signed = pybergshamra.sign_enveloped(self._ctx(), doc, reference_id="X")
        assert signed.index("<ds:Signature") < signed.index("</root>")
        assert pybergshamra.verify(self._verify_ctx(), signed).is_valid

    def test_sign_enveloped_rejects_empty_reference_id(self):
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(self._ctx(), self.DOC, reference_id="")

    def test_sign_enveloped_rejects_hash_prefixed_reference_id(self):
        # A raw ID is expected; a leading '#' would otherwise produce URI="##..".
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(
                self._ctx(), self.DOC, reference_id="#ABC123"
            )

    def test_sign_enveloped_rejects_empty_certificate_block(self):
        bad_cert = (
            "-----BEGIN CERTIFICATE-----\n"
            "-----END CERTIFICATE-----\n"
        )
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(self._ctx(), self.DOC, cert_pem=bad_cert)

    def test_sign_enveloped_rejects_nested_certificate_block(self):
        bad_cert = (
            "-----BEGIN CERTIFICATE-----\n"
            "AAAA\n"
            "-----BEGIN CERTIFICATE-----\n"
            "AAAA\n"
            "-----END CERTIFICATE-----\n"
        )
        with pytest.raises(ValueError):
            pybergshamra.sign_enveloped(self._ctx(), self.DOC, cert_pem=bad_cert)



class TestTrustedKeySet:
    """Verification against several trusted certificates (certificate rollover).

    With ``trusted_keys_only`` (the ``DsigContext`` default) any trusted key in
    the manager that fits the SignatureMethod may verify the signature. Keys
    embedded in the document are never used. See bergshamra ADR-0013.
    """

    DOC = (
        '<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
        'entityID="https://eidas.example.eu/metadata">'
        "<md:Extensions>country metadata</md:Extensions>"
        "</md:EntityDescriptor>"
    )

    @staticmethod
    def _cert_pem(n):
        return (KEYS_DIR / f"same-subj-cert{n}.pem").read_bytes()

    @classmethod
    def _cert(cls, n):
        return pybergshamra.load_x509_cert_pem(cls._cert_pem(n))

    @classmethod
    def _sign(cls, key_path, cert_pem):
        mgr = KeysManager()
        mgr.add_key(pybergshamra.load_key_file(str(key_path)))
        return pybergshamra.sign_enveloped(
            DsigContext(mgr), cls.DOC, cert_pem=cert_pem.decode()
        )

    @classmethod
    def _sign_with(cls, n):
        return cls._sign(KEYS_DIR / f"same-subj-key{n}.pem", cls._cert_pem(n))

    @staticmethod
    def _verify(keys, signed):
        mgr = KeysManager()
        mgr.add_keys(keys)
        return pybergshamra.verify(DsigContext(mgr), signed)

    @pytest.mark.parametrize("signer", [1, 2])
    @pytest.mark.parametrize("order", [(1, 2), (2, 1)])
    def test_either_certificate_verifies(self, signer, order):
        signed = self._sign_with(signer)
        result = self._verify([self._cert(n) for n in order], signed)
        assert result.is_valid, result.reason
        assert result.key_info.x509_chain[0] == self._cert(signer).x509_chain[0]

    def test_separate_add_key_calls_are_equivalent(self):
        signed = self._sign_with(2)
        mgr = KeysManager()
        for n in (1, 2):
            mgr.add_key(self._cert(n))
        assert pybergshamra.verify(DsigContext(mgr), signed).is_valid

    def test_signer_not_in_manager_is_rejected(self):
        # Signed with rsa-2048, which embeds its own certificate; neither
        # trusted certificate matches and the inline one must not be used.
        signed = self._sign(
            RSA_DIR / "rsa-2048-key.pem", (RSA_DIR / "rsa-2048-cert.pem").read_bytes()
        )
        assert "X509Certificate" in signed
        result = self._verify([self._cert(1), self._cert(2)], signed)
        assert not result.is_valid
        assert result.reason == (
            "signature value verification failed with each of the 2 trusted keys"
        )

    def test_key_name_reports_the_verifying_certificate(self):
        old, new = self._cert(1), self._cert(2)
        old.name, new.name = "old", "new"
        result = self._verify([old, new], self._sign_with(2))
        assert result.is_valid
        assert result.key_info.key_name == "new"


class TestStreamingDocumentParity:
    """Regression tests keeping streaming document signing/verification in parity
    with Bergshamra's DOM pipeline (first-signature semantics and ADR-0014 ID rules).
    """

    @staticmethod
    def _sign_ctx(rsa_private_key, id_attrs=()):
        mgr = KeysManager()
        mgr.add_key(rsa_private_key)
        ctx = DsigContext(mgr)
        for attr in id_attrs:
            ctx.add_id_attr(attr)
        return ctx

    @staticmethod
    def _verify_ctx(rsa_cert_key, id_attrs=()):
        mgr = KeysManager()
        mgr.add_key(rsa_cert_key)
        ctx = DsigContext(mgr)
        for attr in id_attrs:
            ctx.add_id_attr(attr)
        return ctx

    @staticmethod
    def _mutate_document(doc):
        """Force pyuppsala out of its raw-source buffer into live DOM mode."""
        doc.discard_input()
        return doc

    @pytest.mark.parametrize(
        "outer_xml",
        [
            '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
            "<Data>payload</Data>"
            "</ds:Signature>",
            '<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">'
            "<Data>payload</Data>"
            "</Signature>",
        ],
    )
    def test_verify_document_rejects_nested_signature_under_signature_root(
        self, rsa_private_key, rsa_cert_key, outer_xml
    ):
        """When the root element is ds:Signature without SignedInfo,
        verify_document must inspect it first (failing like verify()) rather
        than selecting a valid nested ds:Signature child.
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)
        signed = pybergshamra.sign_enveloped(sign_ctx, outer_xml)

        with pytest.raises(BergshamraError, match="SignedInfo"):
            pybergshamra.verify(verify_ctx, signed)

        # Unmutated parsed pyuppsala.Document
        with pytest.raises(BergshamraError, match="SignedInfo"):
            pybergshamra.verify_document(verify_ctx, pyuppsala.parse(signed))

        # Mutated / input-discarded live pyuppsala.Document
        doc = self._mutate_document(pyuppsala.parse(signed))
        with pytest.raises(BergshamraError, match="SignedInfo"):
            pybergshamra.verify_document(verify_ctx, doc)

    def test_verify_document_allows_non_dsig_signature_root(
        self, rsa_private_key, rsa_cert_key
    ):
        """A root element named <Signature> outside the XML-DSig namespace is
        not a DSig signature, so its child <ds:Signature> is verified normally.
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)
        doc = pyuppsala.parse('<Signature xmlns="urn:example" ID="r1"><Data>hi</Data></Signature>')
        pybergshamra.sign_enveloped_document(sign_ctx, doc, reference_id="r1")

        assert pybergshamra.verify(verify_ctx, doc.to_xml()).is_valid
        assert pybergshamra.verify_document(verify_ctx, doc).is_valid
        assert pybergshamra.verify_document(verify_ctx, pyuppsala.parse(doc.to_xml())).is_valid

    @pytest.mark.parametrize("reference_id", ["x", None])
    def test_sign_enveloped_document_rejects_namespaced_duplicate_id(
        self, rsa_private_key, reference_id
    ):
        """Root ID='x' and descendant w:Id='x' must fail with duplicate ID in
        sign_enveloped_document(), matching sign_enveloped().
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        xml = '<Root xmlns:w="urn:w" ID="x"><Child w:Id="x">hi</Child></Root>'

        with pytest.raises(XmlError, match="duplicate ID: x"):
            pybergshamra.sign_enveloped(sign_ctx, xml, reference_id=reference_id)

        with pytest.raises(XmlError, match="duplicate ID: x"):
            pybergshamra.sign_enveloped_document(
                sign_ctx, pyuppsala.parse(xml), reference_id=reference_id
            )

        doc = self._mutate_document(pyuppsala.parse(xml))
        with pytest.raises(XmlError, match="duplicate ID: x"):
            pybergshamra.sign_enveloped_document(sign_ctx, doc, reference_id=reference_id)

    @pytest.mark.parametrize("reference_id", ["x", None])
    def test_verify_document_rejects_namespaced_duplicate_id(
        self, rsa_private_key, rsa_cert_key, reference_id
    ):
        """Root ID='x' and descendant w:Id='x' must raise XmlError('duplicate ID: x')
        in verify_document(), matching verify().
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)
        clean_xml = '<Root xmlns:w="urn:w" ID="x"><Child>hi</Child></Root>'
        signed = pybergshamra.sign_enveloped(sign_ctx, clean_xml, reference_id=reference_id)
        with_dup = signed.replace("<Child>", '<Child w:Id="x">')

        with pytest.raises(XmlError, match="duplicate ID: x"):
            pybergshamra.verify(verify_ctx, with_dup)

        with pytest.raises(XmlError, match="duplicate ID: x"):
            pybergshamra.verify_document(verify_ctx, pyuppsala.parse(with_dup))

        doc = self._mutate_document(pyuppsala.parse(with_dup))
        with pytest.raises(XmlError, match="duplicate ID: x"):
            pybergshamra.verify_document(verify_ctx, doc)

    def test_verify_document_rejects_namespaced_collision_with_signature_id(
        self, rsa_private_key, rsa_cert_key
    ):
        """A namespaced ID on a descendant colliding with an Id on <ds:Signature>
        must be rejected as a duplicate ID by verify_document().
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)
        clean_xml = '<Root xmlns:w="urn:w" ID="root-1"><Child>hi</Child></Root>'
        signed = pybergshamra.sign_enveloped(sign_ctx, clean_xml, reference_id="root-1")
        with_sig_dup = signed.replace(
            "<ds:Signature ", '<ds:Signature Id="sig-1" ', 1
        ).replace("<Child>", '<Child w:Id="sig-1">')

        with pytest.raises(XmlError, match="duplicate ID: sig-1"):
            pybergshamra.verify(verify_ctx, with_sig_dup)

        with pytest.raises(XmlError, match="duplicate ID: sig-1"):
            pybergshamra.verify_document(verify_ctx, pyuppsala.parse(with_sig_dup))

    def test_custom_id_attr_namespaced_duplicate_rejected(
        self, rsa_private_key, rsa_cert_key
    ):
        """Custom registered ID attributes are matched namespace-independently
        in both streaming signing and streaming verification.
        """
        sign_ctx = self._sign_ctx(rsa_private_key, id_attrs=("CustomID",))
        verify_ctx = self._verify_ctx(rsa_cert_key, id_attrs=("CustomID",))

        dup_xml = '<Root xmlns:w="urn:w" CustomID="c1"><Child w:CustomID="c1">hi</Child></Root>'
        with pytest.raises(XmlError, match="duplicate ID: c1"):
            pybergshamra.sign_enveloped_document(
                sign_ctx, pyuppsala.parse(dup_xml), reference_id="c1"
            )

        clean_xml = '<Root xmlns:w="urn:w" CustomID="c1"><Child>hi</Child></Root>'
        signed = pybergshamra.sign_enveloped(sign_ctx, clean_xml, reference_id="c1")
        tampered = signed.replace("<Child>", '<Child w:CustomID="c1">')
        with pytest.raises(XmlError, match="duplicate ID: c1"):
            pybergshamra.verify_document(verify_ctx, pyuppsala.parse(tampered))

    @pytest.mark.parametrize(
        "xml",
        [
            '<Root ID="x" Id="x"><Child>hi</Child></Root>',
            '<Root xmlns:w="urn:w" ID="x" w:Id="x"><Child ID="y" Id="y">hi</Child></Root>',
            '<Root xmlns:w="urn:w" w:Id="x"><Child>hi</Child></Root>',
        ],
    )
    def test_same_element_id_aliases_and_namespaced_root_id_permitted(
        self, rsa_private_key, rsa_cert_key, xml
    ):
        """Same-element ID aliases (e.g. ID='x' Id='x' or ID='x' w:Id='x') and
        namespaced root IDs (w:Id='x') are accepted by both
        sign_enveloped_document() and verify_document(), matching Bergshamra.
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)

        doc = pyuppsala.parse(xml)
        pybergshamra.sign_enveloped_document(sign_ctx, doc, reference_id="x")

        signed_xml = doc.to_xml()
        assert pybergshamra.verify(verify_ctx, signed_xml).is_valid
        assert pybergshamra.verify_document(verify_ctx, doc).is_valid
        assert pybergshamra.verify_document(verify_ctx, pyuppsala.parse(signed_xml)).is_valid

    def test_verify_document_holds_guard_between_inspect_and_stream(
        self, rsa_private_key, rsa_cert_key
    ):
        """A concurrent sign_enveloped_document() must not mutate the tree
        between verify_document()'s inspection and C14N streaming phases.
        """
        import threading
        import time

        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)

        doc = pyuppsala.parse('<Root ID="r1"><Child>payload</Child></Root>')
        pybergshamra.sign_enveloped_document(sign_ctx, doc, reference_id="r1")

        entered_stream = threading.Event()
        stream_finished = threading.Event()
        signer_finished_before_stream = []
        signer_errors = []

        class RacingProxy:
            def __init__(self, inner):
                self._inner = inner

            def __getattr__(self, name):
                return getattr(self._inner, name)

            def _stream_c14n(self, *args, **kwargs):
                entered_stream.set()
                # Give the concurrent signer thread a window to try splicing
                # before streaming begins; doclock must block it until we finish.
                time.sleep(0.05)
                try:
                    return self._inner._stream_c14n(*args, **kwargs)
                finally:
                    stream_finished.set()

        proxy = RacingProxy(doc)

        def concurrent_signer():
            try:
                assert entered_stream.wait(timeout=5.0)
                pybergshamra.sign_enveloped_document(sign_ctx, proxy, reference_id="r1")
                if not stream_finished.is_set():
                    signer_finished_before_stream.append(True)
            except BaseException as exc:  # pragma: no cover - surfaced below
                signer_errors.append(exc)

        t = threading.Thread(target=concurrent_signer)
        t.start()
        try:
            res = pybergshamra.verify_document(verify_ctx, proxy)
        finally:
            t.join(timeout=10.0)

        assert not t.is_alive(), "concurrent signer thread deadlocked"
        assert signer_errors == []
        assert signer_finished_before_stream == []
        assert res.is_valid, res.reason
        all_results = pybergshamra.verify_all_document(verify_ctx, doc)
        assert len(all_results) == 2
        assert all_results[0].is_valid, all_results[0].reason

    def test_verify_document_concurrent_with_sign_enveloped_document(
        self, rsa_private_key, rsa_cert_key
    ):
        """Real concurrent verify_document() and sign_enveloped_document() calls
        on the same pyuppsala.Document never observe torn inspect/stream state.
        """
        import threading

        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)

        doc = pyuppsala.parse('<Root ID="r1"><Child>payload</Child></Root>')
        pybergshamra.sign_enveloped_document(sign_ctx, doc, reference_id="r1")

        barrier = threading.Barrier(5)
        errors = []
        verify_results = []

        def signer():
            try:
                barrier.wait(timeout=5.0)
                pybergshamra.sign_enveloped_document(sign_ctx, doc, reference_id="r1")
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        def verifier():
            try:
                barrier.wait(timeout=5.0)
                for _ in range(5):
                    verify_results.append(pybergshamra.verify_document(verify_ctx, doc))
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=signer) for _ in range(2)] + [
            threading.Thread(target=verifier) for _ in range(3)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
            assert not t.is_alive(), "worker thread deadlocked"

        assert errors == []
        assert len(verify_results) == 15
        assert all(r.is_valid for r in verify_results), [
            r.reason for r in verify_results if not r.is_valid
        ]
        all_results = pybergshamra.verify_all_document(verify_ctx, doc)
        assert len(all_results) == 3
        assert all_results[0].is_valid, all_results[0].reason

    @pytest.mark.parametrize("reference_id", ["r1", None])
    def test_relative_namespace_uri_raises_bergshamra_error_on_sign_document(
        self, rsa_private_key, reference_id
    ):
        """Canonicalization failures from pyuppsala._stream_c14n (such as
        relative namespace URIs) must raise BergshamraError, not leak
        pyuppsala.XmlNamespaceError.
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        xml = '<Root xmlns:p="relative" ID="r1"><p:Child>hi</p:Child></Root>'

        with pytest.raises(BergshamraError, match="relative"):
            pybergshamra.sign_enveloped_document(
                sign_ctx, pyuppsala.parse(xml), reference_id=reference_id
            )

    def test_relative_namespace_uri_raises_bergshamra_error_on_verify_document(
        self, rsa_private_key, rsa_cert_key
    ):
        """verify_document() translates pyuppsala streaming C14N errors for
        relative namespace URIs into BergshamraError rather than propagating
        pyuppsala.XmlNamespaceError.
        """
        sign_ctx = self._sign_ctx(rsa_private_key)
        verify_ctx = self._verify_ctx(rsa_cert_key)
        xml = '<Root xmlns:p="relative" ID="r1"><p:Child>hi</p:Child></Root>'
        signed = pybergshamra.sign_enveloped(sign_ctx, xml, reference_id="r1")

        with pytest.raises(BergshamraError, match="relative"):
            pybergshamra.verify_document(verify_ctx, pyuppsala.parse(signed))

        doc = self._mutate_document(pyuppsala.parse(signed))
        with pytest.raises(BergshamraError, match="relative"):
            pybergshamra.verify_document(verify_ctx, doc)
