.PHONY: check test references references-check kimi-plugin conformance-kimi dist

PYTHON ?= python3

check: test references-check kimi-plugin conformance-kimi

test:
	$(PYTHON) -m unittest discover -s tests -v

references:
	$(PYTHON) skills/tools/generate_tool_reference.py

references-check:
	$(PYTHON) skills/tools/generate_tool_reference.py --check

kimi-plugin:
	$(PYTHON) clients/kimi/build.py

conformance-kimi:
	$(PYTHON) conformance/kimi/run.py

dist:
	$(PYTHON) build.py
