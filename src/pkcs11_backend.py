# SPDX-License-Identifier: Apache-2.0
"""PKCS#11 token backend for the composite hybrid signer.

The backend keeps the user PIN and token session inside this module. It looks
up private and public key objects by pinned label and CKA_ID, never exports
private key material, and supports Ed25519 through CKM_EDDSA. An ML-DSA-65
mechanism is used only when the deployment explicitly supplies a supported
mechanism value; SoftHSM 2.6.1 does not advertise one, so capability returns
False rather than pretending the token can sign the PQC half.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from signer_adapter import KeyRef, SignerAdapterError


@dataclass(frozen=True)
class PKCS11KeySpec:
    """Pinned token object references for one signing half."""

    label: str
    object_id: bytes
    role: str
    mechanism: Any = None

    def __post_init__(self) -> None:
        if not isinstance(self.label, str) or not self.label:
            raise SignerAdapterError("PKCS#11 key label must be non-empty")
        if type(self.object_id) is not bytes or not self.object_id:
            raise SignerAdapterError("PKCS#11 key id must be non-empty bytes")
        if self.role not in ("classical", "pqc"):
            raise SignerAdapterError("PKCS#11 role must be classical or pqc")
        if not isinstance(self.mechanism, (type(None), int)):
            raise SignerAdapterError("PKCS#11 mechanism must be an int or None")


class PKCS11TokenBackend:
    """SigningBackend over a PKCS#11 token library."""

    def __init__(
        self,
        *,
        module_path: str,
        token_label: str,
        user_pin: str,
        key_specs: dict[KeyRef, PKCS11KeySpec],
        lib_loader: Callable[[str], Any] | None = None,
    ) -> None:
        if not isinstance(module_path, str) or not module_path:
            raise SignerAdapterError("PKCS#11 module path must be non-empty")
        if not isinstance(token_label, str) or not token_label:
            raise SignerAdapterError("PKCS#11 token label must be non-empty")
        if type(user_pin) is not str or not user_pin:
            raise SignerAdapterError("PKCS#11 user PIN must be non-empty")
        if not isinstance(key_specs, dict) or not key_specs:
            raise SignerAdapterError("PKCS#11 key specs must be a mapping")
        for ref, spec in key_specs.items():
            if not isinstance(ref, KeyRef) or not isinstance(spec, PKCS11KeySpec):
                raise SignerAdapterError("invalid PKCS#11 key spec entry")
        if lib_loader is None:
            try:
                import pkcs11  # type: ignore
            except Exception:
                raise SignerAdapterError("python-pkcs11 is not installed") from None
            lib_loader = pkcs11.lib
        self._module_path = module_path
        self._token_label = token_label
        self._pin = user_pin
        self._specs = dict(key_specs)
        self._load_lib = lib_loader

    def __repr__(self) -> str:
        return "PKCS11TokenBackend(<PIN, session and private objects hidden>)"

    def _spec(self, key_ref: KeyRef, role: str) -> PKCS11KeySpec:
        if not isinstance(key_ref, KeyRef):
            raise SignerAdapterError("PKCS#11 key reference is invalid")
        spec = self._specs.get(key_ref)
        if spec is None or spec.role != role:
            raise SignerAdapterError("PKCS#11 key reference is not provisioned")
        return spec

    def _open(self):
        try:
            lib = self._load_lib(self._module_path)
            token = next(
                (t for t in lib.get_tokens(token_label=self._token_label)), None
            )
            if token is None:
                raise SignerAdapterError("PKCS#11 token unavailable")
            return token.open(user_pin=self._pin, rw=False)
        except SignerAdapterError:
            raise
        except Exception:
            raise SignerAdapterError("PKCS#11 token unavailable") from None

    @staticmethod
    def _mechanism_name(mechanism: Any) -> str:
        return str(getattr(mechanism, "name", mechanism)).upper()

    def capability(self, key_ref: KeyRef, role: str) -> bool:
        try:
            spec = self._spec(key_ref, role)
        except SignerAdapterError:
            return False
        if spec.mechanism is None:
            return False
        try:
            session = self._open()
            try:
                seq = session.token.slot.get_mechanisms()
                supported = list(seq) if seq is not None else []
            finally:
                session.close()
        except Exception:
            return False
        want = "EDDSA" if role == "classical" else "ML_DSA"
        if not any(self._mechanism_name(m) == want for m in supported):
            return False
        try:
            session = self._open()
            try:
                self._find_object(session, spec, "PUBLIC_KEY")
                self._find_object(session, spec, "PRIVATE_KEY")
            finally:
                session.close()
        except Exception:
            return False
        return True

    def health(self) -> bool:
        try:
            session = self._open()
            session.close()
            return True
        except Exception:
            return False

    def _find_object(self, session: Any, spec: PKCS11KeySpec, object_class: str):
        import pkcs11  # type: ignore

        objects = session.get_objects(
            {
                pkcs11.Attribute.CLASS: getattr(pkcs11.ObjectClass, object_class),
                pkcs11.Attribute.LABEL: spec.label,
                pkcs11.Attribute.ID: spec.object_id,
            }
        )
        obj = next(iter(objects), None)
        if obj is None:
            raise SignerAdapterError("PKCS#11 key object unavailable")
        return obj

    def _public_for(self, key_ref: KeyRef, role: str) -> bytes:
        import pkcs11  # type: ignore

        spec = self._spec(key_ref, role)
        session = self._open()
        try:
            obj = self._find_object(session, spec, "PUBLIC_KEY")
            point = obj[pkcs11.Attribute.EC_POINT]
            if type(point) is not bytes:
                raise SignerAdapterError("PKCS#11 public key is malformed")
            # PKCS#11 returns the Ed25519 point wrapped in a DER OCTET STRING.
            if len(point) == 34 and point[:2] == b"\x04\x20":
                return point[2:]
            if len(point) == 32:
                return point
            raise SignerAdapterError("PKCS#11 public key has wrong length")
        except SignerAdapterError:
            raise
        except Exception:
            raise SignerAdapterError("PKCS#11 public key unavailable") from None
        finally:
            try:
                session.close()
            except Exception:
                pass

    def public_bytes(self, key_ref: KeyRef) -> bytes:
        # The role is needed only to locate the provisioned spec.
        for role in ("classical", "pqc"):
            try:
                return self._public_for(key_ref, role)
            except SignerAdapterError:
                continue
        raise SignerAdapterError("PKCS#11 public key unavailable")

    def sign(self, key_ref: KeyRef, message: bytes) -> bytes:
        if type(message) is not bytes or not message:
            raise SignerAdapterError("PKCS#11 signing message must be non-empty")
        import pkcs11  # type: ignore

        spec = None
        for role in ("classical", "pqc"):
            try:
                spec = self._spec(key_ref, role)
                break
            except SignerAdapterError:
                continue
        if spec is None or spec.mechanism is None:
            raise SignerAdapterError("PKCS#11 key reference is not provisioned")
        session = self._open()
        try:
            obj = self._find_object(session, spec, "PRIVATE_KEY")
            sig = obj.sign(message, mechanism=pkcs11.Mechanism(spec.mechanism))
            if type(sig) is not bytes or not sig:
                raise SignerAdapterError("PKCS#11 returned no signature")
            return sig
        except SignerAdapterError:
            raise
        except Exception:
            raise SignerAdapterError("PKCS#11 signing failed") from None
        finally:
            try:
                session.close()
            except Exception:
                pass
