.PHONY: check test conformance-fake

PYTHON ?= python3

check: test

test:
	PYTHONPATH=.:../generic $(PYTHON) -m unittest discover -s tests -v

# Runnable Pi conformance report (deterministic fake MCP; no pi binary needed).
conformance-fake:
	PYTHONPATH=.:../generic $(PYTHON) run_conformance.py --project ../.. --mode fake
