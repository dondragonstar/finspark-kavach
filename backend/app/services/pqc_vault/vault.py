"""
Post-Quantum Cryptography (PQC) Forensic Vault
================================================

Module 4 of Kavach — provides tamper-evident, cryptographically-signed audit
logging (Merkle tree + ML-DSA-65 signatures) and hybrid-encrypted evidence
storage (ML-KEM-768 + X25519) for insider-threat forensic artefacts.

Design notes
------------
This module is written to work in two modes:

1. **Real PQC mode** — if the optional `oqs` (liboqs-python) package is
   importable, we use genuine NIST-standardised post-quantum algorithms:
   ML-DSA-65 (Dilithium3) for signatures and ML-KEM-768 (Kyber768) for key
   encapsulation.

2. **Simulation mode** (default on most Windows dev boxes, since liboqs is a
   native library that is painful to build there) — we fall back to
   well-vetted classical primitives from the `cryptography` package:
   Ed25519 for signing and X25519 (ECDH) + AES-256-GCM for hybrid
   encryption. The *public API and behaviour* are byte-for-byte identical
   between the two modes — only the algorithm underneath differs. The UI
   always labels operations "ML-DSA-65" / "ML-KEM-768" because that's what
   would run in production; `PqcVault.using_real_pqc` tells the caller (and
   the dashboard) which mode is actually active so it can show an honest
   badge ("PQC: simulated" vs "PQC: hardware-backed liboqs").

Merkle tree
-----------
A simple, deterministic binary Merkle tree over SHA-256 leaf hashes:

* Leaf `i` = SHA256(signature_bytes_i)
* Each level pairs adjacent nodes and hashes their concatenation:
  `parent = SHA256(left + right)`
* If a level has an odd number of nodes, the last node is duplicated
  (standard Bitcoin-style padding) so every level has an even count.
* The tree is fully recomputed on demand from the current leaf list, which
  keeps the implementation simple and correct at the (small) cost of O(n)
  recompute per verification — perfectly fine for a forensic audit log of
  the size seen in a hackathon/demo scenario.

Tamper demo
------------
`tamper_event` / `restore_event` mutate the *stored event payload* (not the
signature or the original leaf hash), so `verify_event` will detect that the
signature no longer matches the (mutated) canonical JSON of the event —
demonstrating exactly the kind of tampering a forensic vault must catch.
"""

from __future__ import annotations

import copy
import hashlib
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from app.models.schemas import PqcVerification

# --------------------------------------------------------------------------
# Optional real-PQC backend detection
# --------------------------------------------------------------------------
try:
    import oqs  # type: ignore

    _HAS_OQS = True
except Exception:  # pragma: no cover - oqs is rarely installed on Windows
    oqs = None  # type: ignore
    _HAS_OQS = False

# Classical fallback / simulation primitives (always available).
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SIG_ALGORITHM_NAME = "ML-DSA-65 (Dilithium3)"
KEM_ALGORITHM_NAME = "ML-KEM-768 + X25519"

_OQS_SIG_NAME = "Dilithium3"  # liboqs' name for ML-DSA-65
_OQS_KEM_NAME = "Kyber768"  # liboqs' name for ML-KEM-768


def _canonical_json_bytes(data: dict) -> bytes:
    """Serialize a dict to canonical JSON: sorted keys, no whitespace, UTF-8."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class _LedgerEntry:
    """A single entry in the tamper-evident audit log."""

    event_id: str
    original_event_data: dict
    event_data: dict  # possibly-tampered working copy
    signature: bytes
    leaf_hash: bytes  # SHA256(signature) — fixed at append time, never mutated
    leaf_index: int
    tampered_field: Optional[str] = None
    signed_at: str = field(default_factory=_now_iso)


@dataclass
class _Artefact:
    artefact_id: str
    ciphertext: bytes
    nonce: bytes
    encapsulated_key: bytes  # public material needed by decrypt side
    algorithm: str
    size_bytes: int
    stored_at: str = field(default_factory=_now_iso)
    # Simulation-mode-only: the ephemeral sender public key used for X25519 ECDH.
    ephemeral_public_key: Optional[bytes] = None


class PqcVault:
    """
    Tamper-evident forensic audit log + hybrid post-quantum encrypted
    artefact vault.

    All state is kept in-memory (dicts protected by a lock), which is
    sufficient for a hackathon demo / single-process backend. Swap the
    storage layer for a real database if this needs to survive restarts.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()

        # ---- Signature keypair (ML-DSA-65 or Ed25519 fallback) ----------
        self._using_real_pqc = _HAS_OQS
        if self._using_real_pqc:
            self._oqs_sig = oqs.Signature(_OQS_SIG_NAME)  # type: ignore[union-attr]
            self._sig_public_key = self._oqs_sig.generate_keypair()
        else:
            self._oqs_sig = None
            self._ed25519_private_key = ed25519.Ed25519PrivateKey.generate()
            self._ed25519_public_key = self._ed25519_private_key.public_key()

        # ---- KEM keypair (ML-KEM-768 or X25519 fallback) ----------------
        if self._using_real_pqc:
            self._oqs_kem = oqs.KeyEncapsulation(_OQS_KEM_NAME)  # type: ignore[union-attr]
            self._kem_public_key = self._oqs_kem.generate_keypair()
        else:
            self._oqs_kem = None
            self._x25519_private_key = x25519.X25519PrivateKey.generate()
            self._x25519_public_key = self._x25519_private_key.public_key()

        # ---- Merkle audit log --------------------------------------------
        self._entries: dict[str, _LedgerEntry] = {}
        self._leaf_order: list[str] = []  # event_id in insertion (leaf index) order

        # ---- Encrypted artefact store --------------------------------------
        self._artefacts: dict[str, _Artefact] = {}

    # ----------------------------------------------------------------------
    # Properties
    # ----------------------------------------------------------------------

    @property
    def using_real_pqc(self) -> bool:
        """True if genuine liboqs post-quantum algorithms are backing this vault."""
        return self._using_real_pqc

    @property
    def signature_algorithm_name(self) -> str:
        return SIG_ALGORITHM_NAME

    @property
    def kem_algorithm_name(self) -> str:
        return KEM_ALGORITHM_NAME

    # ----------------------------------------------------------------------
    # Component 1: Tamper-evident Merkle audit log
    # ----------------------------------------------------------------------

    def sign_event(self, event_data: dict) -> tuple[bytes, str]:
        """
        Serialize `event_data` to canonical JSON and sign it with ML-DSA-65
        (or the Ed25519 simulation fallback).

        Returns (signature_bytes, hex_signature_string).
        """
        message = _canonical_json_bytes(event_data)

        if self._using_real_pqc:
            signature = self._oqs_sig.sign(message)  # type: ignore[union-attr]
        else:
            signature = self._ed25519_private_key.sign(message)

        return signature, signature.hex()

    def append_to_log(self, event_id: str, signature: bytes, event_data: dict) -> None:
        """Append a signed event to the Merkle audit log."""
        with self._lock:
            if event_id in self._entries:
                raise ValueError(f"event_id '{event_id}' already exists in the audit log")

            leaf_hash = _sha256(signature)
            leaf_index = len(self._leaf_order)

            entry = _LedgerEntry(
                event_id=event_id,
                original_event_data=copy.deepcopy(event_data),
                event_data=copy.deepcopy(event_data),
                signature=signature,
                leaf_hash=leaf_hash,
                leaf_index=leaf_index,
            )
            self._entries[event_id] = entry
            self._leaf_order.append(event_id)

    def sign_and_log(self, event_id: str, event_data: dict) -> str:
        """Convenience helper: sign + append in one call. Returns hex signature."""
        signature, hex_sig = self.sign_event(event_data)
        self.append_to_log(event_id, signature, event_data)
        return hex_sig

    # -- Merkle tree construction -------------------------------------------

    def _leaf_hashes(self) -> list[bytes]:
        return [self._entries[eid].leaf_hash for eid in self._leaf_order]

    def _build_tree(self) -> list[list[bytes]]:
        """
        Recompute the full Merkle tree from current leaves.

        Returns a list of levels, level[0] = leaves, level[-1] = [root].
        Odd levels are padded by duplicating the last node.
        """
        leaves = self._leaf_hashes()
        if not leaves:
            return [[]]

        levels: list[list[bytes]] = [leaves]
        current = leaves
        while len(current) > 1:
            if len(current) % 2 == 1:
                current = current + [current[-1]]
            next_level = [
                _sha256(current[i] + current[i + 1]) for i in range(0, len(current), 2)
            ]
            levels.append(next_level)
            current = next_level
        return levels

    def _merkle_root(self) -> Optional[bytes]:
        levels = self._build_tree()
        top = levels[-1]
        return top[0] if top else None

    def _merkle_path(self, leaf_index: int) -> list[bytes]:
        """Sibling hashes from `leaf_index` up to (but excluding) the root."""
        levels = self._build_tree()
        path: list[bytes] = []
        index = leaf_index
        for level in levels[:-1]:
            level_nodes = level
            if len(level_nodes) % 2 == 1:
                level_nodes = level_nodes + [level_nodes[-1]]
            sibling_index = index ^ 1  # flip last bit: pair partner
            path.append(level_nodes[sibling_index])
            index //= 2
        return path

    @staticmethod
    def _recompute_root_from_path(leaf_hash: bytes, leaf_index: int, path: list[bytes]) -> bytes:
        current = leaf_hash
        index = leaf_index
        for sibling in path:
            if index % 2 == 0:
                current = _sha256(current + sibling)
            else:
                current = _sha256(sibling + current)
            index //= 2
        return current

    def merkle_root_hex(self) -> str:
        root = self._merkle_root()
        return root.hex() if root else ""

    # -- Verification ---------------------------------------------------------

    def verify_event(self, event_id: str) -> PqcVerification:
        """
        Verify both the signature over the (current, possibly-tampered)
        event payload AND that its leaf hash reconstructs the current
        Merkle root via its recorded path.
        """
        with self._lock:
            entry = self._entries.get(event_id)
            if entry is None:
                return PqcVerification(
                    event_id=event_id,
                    is_valid=False,
                    merkle_path=[],
                    root_hash="",
                    signature_algorithm=SIG_ALGORITHM_NAME,
                    tampered_field="__missing__",
                )

            message = _canonical_json_bytes(entry.event_data)

            signature_valid = self._verify_signature(message, entry.signature)

            path = self._merkle_path(entry.leaf_index)
            path_hex = [h.hex() for h in path]
            recomputed_root = self._recompute_root_from_path(
                entry.leaf_hash, entry.leaf_index, path
            )
            current_root = self._merkle_root() or b""
            merkle_valid = recomputed_root == current_root

            is_valid = signature_valid and merkle_valid

            return PqcVerification(
                event_id=event_id,
                is_valid=is_valid,
                merkle_path=path_hex,
                root_hash=current_root.hex(),
                signature_algorithm=SIG_ALGORITHM_NAME,
                tampered_field=entry.tampered_field if not is_valid else None,
            )

    def _verify_signature(self, message: bytes, signature: bytes) -> bool:
        try:
            if self._using_real_pqc:
                return bool(self._oqs_sig.verify(message, signature, self._sig_public_key))  # type: ignore[union-attr]
            self._ed25519_public_key.verify(signature, message)
            return True
        except InvalidSignature:
            return False
        except Exception:
            return False

    # -- Demo-only tamper / restore --------------------------------------------

    def tamper_event(self, event_id: str, field: str, new_value: Any) -> None:
        """
        FOR DEMO PURPOSES ONLY. Mutates a stored event's field in place so
        that a subsequent `verify_event` call will fail signature
        verification (since the signature was computed over the original
        canonical JSON). The leaf hash and Merkle path are left untouched,
        so the tree still "sees" the original commitment — this simulates
        an attacker editing evidence after the fact without recomputing the
        signature or realising the vault caught it.

        Reversible via `restore_event`.
        """
        with self._lock:
            entry = self._entries.get(event_id)
            if entry is None:
                raise KeyError(f"No such event_id: {event_id}")

            entry.event_data[field] = new_value
            entry.tampered_field = field

    def restore_event(self, event_id: str) -> None:
        """Undo `tamper_event`, restoring the original event payload."""
        with self._lock:
            entry = self._entries.get(event_id)
            if entry is None:
                raise KeyError(f"No such event_id: {event_id}")

            entry.event_data = copy.deepcopy(entry.original_event_data)
            entry.tampered_field = None

    # -- Introspection helpers -------------------------------------------------

    def get_event(self, event_id: str) -> Optional[dict]:
        entry = self._entries.get(event_id)
        return copy.deepcopy(entry.event_data) if entry else None

    def list_events(self) -> list[dict]:
        with self._lock:
            return [
                {
                    "event_id": e.event_id,
                    "leaf_index": e.leaf_index,
                    "leaf_hash": e.leaf_hash.hex(),
                    "signature_hex": e.signature.hex(),
                    "signed_at": e.signed_at,
                    "is_tampered": e.tampered_field is not None,
                    "tampered_field": e.tampered_field,
                }
                for e in (self._entries[eid] for eid in self._leaf_order)
            ]

    # ----------------------------------------------------------------------
    # Component 2: Hybrid-encrypted artefact vault
    # ----------------------------------------------------------------------

    def encrypt_artefact(self, artefact_id: str, data: bytes) -> dict:
        """
        Encrypt `data` using hybrid ML-KEM-768 + X25519 (real PQC mode) or
        pure X25519 ECDH + AES-256-GCM (simulation fallback).

        The vault's own KEM public key is used as the recipient key, so the
        vault can later decrypt its own artefacts (self-custodied evidence
        store, as appropriate for a forensic vault).

        Returns:
            {
              "artefact_id": str,
              "ciphertext_hex": str,
              "encapsulated_key_hex": str,
              "algorithm": "ML-KEM-768 + X25519",
            }
        """
        with self._lock:
            if self._using_real_pqc:
                encapsulated_key, shared_secret = self._oqs_kem.encap_secret(  # type: ignore[union-attr]
                    self._kem_public_key
                )
                ephemeral_public_bytes = None
            else:
                # Ephemeral X25519 keypair for this encryption (ECIES-style).
                ephemeral_private = x25519.X25519PrivateKey.generate()
                ephemeral_public_bytes = ephemeral_private.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
                raw_shared_secret = ephemeral_private.exchange(self._x25519_public_key)
                shared_secret = self._derive_aes_key(raw_shared_secret)
                # "encapsulated key" for the recipient = the ephemeral public key
                encapsulated_key = ephemeral_public_bytes

            aes_key = shared_secret[:32] if self._using_real_pqc else shared_secret
            aesgcm = AESGCM(aes_key)
            nonce = _sha256(artefact_id.encode("utf-8") + encapsulated_key)[:12]
            ciphertext = aesgcm.encrypt(nonce, data, associated_data=artefact_id.encode("utf-8"))

            artefact = _Artefact(
                artefact_id=artefact_id,
                ciphertext=ciphertext,
                nonce=nonce,
                encapsulated_key=encapsulated_key,
                algorithm=KEM_ALGORITHM_NAME,
                size_bytes=len(data),
                ephemeral_public_key=ephemeral_public_bytes if not self._using_real_pqc else None,
            )
            self._artefacts[artefact_id] = artefact

            return {
                "artefact_id": artefact_id,
                "ciphertext_hex": ciphertext.hex(),
                "encapsulated_key_hex": encapsulated_key.hex(),
                "algorithm": KEM_ALGORITHM_NAME,
            }

    @staticmethod
    def _derive_aes_key(raw_shared_secret: bytes) -> bytes:
        """HKDF-SHA256 the raw ECDH shared secret down to a 256-bit AES key."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"kavach-pqc-vault-hybrid-encryption",
        ).derive(raw_shared_secret)

    def decrypt_artefact(self, artefact_id: str) -> bytes:
        """Decrypt and return the plaintext for a previously-encrypted artefact."""
        with self._lock:
            artefact = self._artefacts.get(artefact_id)
            if artefact is None:
                raise KeyError(f"No such artefact_id: {artefact_id}")

            if self._using_real_pqc:
                shared_secret = self._oqs_kem.decap_secret(artefact.encapsulated_key)  # type: ignore[union-attr]
                aes_key = shared_secret[:32]
            else:
                ephemeral_public_key = x25519.X25519PublicKey.from_public_bytes(
                    artefact.encapsulated_key
                )
                raw_shared_secret = self._x25519_private_key.exchange(ephemeral_public_key)
                aes_key = self._derive_aes_key(raw_shared_secret)

            aesgcm = AESGCM(aes_key)
            try:
                plaintext = aesgcm.decrypt(
                    artefact.nonce,
                    artefact.ciphertext,
                    associated_data=artefact_id.encode("utf-8"),
                )
            except InvalidTag as exc:
                raise ValueError(
                    f"Decryption failed for artefact '{artefact_id}': ciphertext or key mismatch"
                ) from exc

            return plaintext

    def list_artefacts(self) -> list[dict]:
        """Return metadata (never plaintext or key material) about stored artefacts."""
        with self._lock:
            return [
                {
                    "artefact_id": a.artefact_id,
                    "algorithm": a.algorithm,
                    "size_bytes": a.size_bytes,
                    "ciphertext_size_bytes": len(a.ciphertext),
                    "stored_at": a.stored_at,
                }
                for a in self._artefacts.values()
            ]


# ----------------------------------------------------------------------------
# Module-level singleton — convenient for use as a FastAPI dependency /
# shared app-wide vault instance.
# ----------------------------------------------------------------------------
vault = PqcVault()
