.PHONY: check test conformance-fake

PYTHON ?= python3

check: test

test:
	$(PYTHON) -m unittest discover -s tests -v

# Runnable baseline conformance report (deterministic, no Docker required).
conformance-fake:
	$(PYTHON) run_conformance.py --project ../.. --mode fake
