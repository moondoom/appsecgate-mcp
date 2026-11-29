.PHONY: check test vendor

PYTHON ?= python3

check: test

# Pi package checks live with the Pi conformance suite (shared harness).
test:
	$(MAKE) -C ../../conformance/pi test

# Vendor the shared portable skills into the package (release builds do the
# same). Sources of truth: ../../skills/ (owned by AP-1).
vendor:
	@if [ -d ../../skills ]; then \
		rm -rf skills && cp -R ../../skills skills && echo "vendored ../../skills -> ./skills"; \
	else \
		echo "shared skills ../../skills not present yet (AP-1); nothing vendored"; \
	fi
