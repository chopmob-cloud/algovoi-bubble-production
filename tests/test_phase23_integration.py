# SPDX-License-Identifier: Apache-2.0
"""End-to-end Phase 2/3 integration: broker, audit, witness, ceremony."""
from __future__ import annotations

import base64
import hashlib

import audit_log as AL
import broker_client as BC
import broker_service as BS
import bubble_life as BL
import ceremony as CE
import era_custody as EC
import era_kdf as EK
import germline_soma as GS
import production_common as PC
import witness as W

NOW = 1700000000
SUITE = "bubble-production-ceremony-v1"


def test_broker_ceremony_operation_is_audited_anchored_and_scoped(tmp_path):
    broker_key = PC.HybridKeyPair.generate()
    caller_key = PC.HybridKeyPair.generate()
    witness = W.Witness(
        PC.HybridKeyPair.generate(),
        tmp_path / "witness.json",
        host="h-witness",
        broker_host="h-broker",
        key_id="w1",
    )
    audit = AL.AuditLog(
        tmp_path / "audit.jsonl",
        PC.HybridKeyPair.generate(),
        anchor=witness.anchor,
        clock=lambda: NOW,
    )
    domain_keys = [PC.HybridKeyPair.generate() for _ in range(3)]
    policy = CE.CeremonyPolicy(
        k=2,
        n=3,
        domain_keys={f"d{i + 1}": key.public for i, key in enumerate(domain_keys)},
        allowed_actions=("derive_era_key",),
        max_clock_skew=60,
        max_era=BL.MAX_EPOCH,
    )
    coordinator = CE.CeremonyCoordinator(
        policy, tmp_path / "ceremony-state.json", clock=lambda: NOW
    )

    def ceremony_handler(caller: str, body: dict) -> dict:
        if caller != "app-a" or set(body) != {"request", "approvals", "operation"}:
            raise ValueError("malformed ceremony request")
        return coordinator.execute(
            body["request"], body["approvals"], operation=body["operation"]
        )

    engine = BS.BrokerEngine(
        broker_key,
        [
            BS.CallerPolicy(
                "app-a",
                caller_key.public,
                ("public_key", "sign", "ceremony", "health"),
                (BS.SIGN_ALGORITHM,),
                ("k1",),
            )
        ],
        audit=audit,
        state_path=tmp_path / "broker-state.json",
        signers={"k1": BS.SoftwareSigner("k1", PC.HybridKeyPair.generate())},
        ceremony_handler=ceremony_handler,
        clock=lambda: NOW,
    )
    client = BC.BrokerClient(
        caller_id="app-a",
        caller_keypair=caller_key,
        broker_public=broker_key.public,
        pinned_fingerprint=BS.key_fingerprint(broker_key.public),
        transport=BC.DirectTransport(engine),
        clock=lambda: NOW,
    )
    root = GS.create_soma_root()
    split = EC.split_root(root, threshold=2, shares=3)
    request = CE.make_ceremony_request(
        action="derive_era_key",
        root_commitment=split["metadata"]["root_commitment"],
        target_era=3,
        purpose="integration",
        suite_id=SUITE,
        certificate_id="cert-integration",
        topology={"k": 2, "n": 3, "domains": ["d1", "d2", "d3"]},
        nonce="ab" * 32,
        created_at=NOW,
    )
    approvals = [
        CE.sign_ceremony_approval(domain_keys[0], request, "d1"),
        CE.sign_ceremony_approval(domain_keys[1], request, "d2"),
    ]
    habitat = b"integration-habitat"
    operation = {
        "shards": [base64.b64encode(shard).decode("ascii") for shard in split["shards"]],
        "metadata": split["metadata"],
        "habitat": habitat.hex(),
        "habitat_digest": hashlib.sha256(habitat).digest().hex(),
        "mlkem_ct_digest": hashlib.sha256(b"ct").digest().hex(),
        "purpose": "era-use",
        "plaintext": "",
        "blob": "",
    }
    response = client.request(
        "ceremony",
        key_id="k1",
        body={"request": request, "approvals": approvals, "operation": operation},
    )
    assert response["ok"] is True
    expected = EK.derive_era_key(
        root,
        suite_id=SUITE,
        era=3,
        habitat_digest=hashlib.sha256(habitat).digest(),
        mlkem_ct_digest=hashlib.sha256(b"ct").digest(),
        purpose="integration",
    )
    assert bytes.fromhex(response["result"]["era_key"]) == expected
    assert root.hex() not in str(response)
    records = audit.verify()
    assert len(records) == 1
    assert records[0]["payload"]["record_type"] == "ceremony_request"
    assert records[0]["payload"]["caller"] == "app-a"
    head = witness.head("broker-audit")
    assert head is not None and head["sequence"] == 1
    assert W.verify_receipt(head["receipt"], witness.public)
