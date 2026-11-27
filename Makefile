.PHONY: demo test verify lint clean

demo:
	python3 src/effective_access_solver/calculus_engine.py --bu retail-banking --requested-wildcard
	python3 src/escalation_graph_scanner/path_prover.py --audit-all-vectors
	python3 src/jit_breakglass_broker/quorum_broker.py --requester sre.lead@enterprise.io --approver1 vp.retail@enterprise.io --approver2 ciso.duty@enterprise.io --ttl-minutes 30

test:
	python3 -m unittest discover -s tests -p "test_*.py" -v

verify:
	python3 src/merkle_iam_audit_chain/verifier.py --ledger evidence/merkle-attestations/latest_iam_attestation.json

lint:
	python3 -m py_compile src/effective_access_solver/calculus_engine.py src/escalation_graph_scanner/path_prover.py src/jit_breakglass_broker/quorum_broker.py src/abac_attribute_validator/validator.py src/boundary_drift_healer/healer.py src/merkle_iam_audit_chain/verifier.py

clean:
	rm -rf __pycache__ */__pycache__ */*/__pycache__
