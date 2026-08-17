DIST := dist

.PHONY: help build-wine build-windows verify clean

help:
	@echo "SysmonStreamer build targets"
	@echo ""
	@echo "  make build-wine     Route C: Wine cross-build (any Linux/macOS + Docker)."
	@echo "                      DEV ITERATION ONLY -- produces a 32-bit exe. See"
	@echo "                      build/README.md before using this for anything you ship."
	@echo "  make build-windows  Route B: genuine Windows-native build. Requires a"
	@echo "                      Windows host running Docker Desktop in Windows"
	@echo "                      container mode -- refuses to run against a Linux daemon."
	@echo "  make verify         Re-run build/verify_build.py against $(DIST)/SysmonStreamer.exe."
	@echo "  make clean          Remove dist/, build/ artifacts, and the deploy zip."
	@echo ""
	@echo "For a company deliverable, use GitHub Actions (Route A) instead --"
	@echo "see build/README.md and .github/workflows/build-agent.yml."

build-wine:
	docker build --platform linux/amd64 -f build/Dockerfile.wine -t sysmonstreamer-wine .
	mkdir -p $(DIST)
	docker run --rm --platform linux/amd64 -v "$(CURDIR)/$(DIST):/out" sysmonstreamer-wine
	@echo ""
	@echo "NOT SHIPPABLE: this is a 32-bit dev build. See build/README.md."

build-windows:
	@daemon_os=$$(docker info --format '{{.OSType}}' 2>/dev/null); \
	if [ "$$daemon_os" != "windows" ]; then \
		echo "error: Docker daemon OSType is '$$daemon_os', not 'windows'."; \
		echo "Route B needs a Windows host running Docker Desktop in Windows"; \
		echo "container mode -- switch Docker Desktop's container mode there,"; \
		echo "or use 'make build-wine' (dev only) / GitHub Actions instead."; \
		exit 1; \
	fi
	docker build -f build/Dockerfile.windows -t sysmonstreamer-build .
	mkdir -p $(DIST)
	docker run --rm -v "$(CURDIR)/$(DIST):C:/out" sysmonstreamer-build

verify:
	python3 build/verify_build.py $(DIST)/SysmonStreamer.exe

clean:
	# NOTE: build/ is the tracked pipeline directory (Dockerfiles, verify_build.py) --
	# never rm -rf it wholesale. A plain (non-Docker) build.bat run drops PyInstaller's
	# own transient cache at build/SysmonStreamer/ inside it; only that subdirectory
	# is safe to remove. The Docker routes build entirely inside the container and
	# never touch the host's build/ at all.
	rm -rf $(DIST) build_stage deploy build/SysmonStreamer SysmonStreamer-Deploy.zip SysmonStreamer.spec
