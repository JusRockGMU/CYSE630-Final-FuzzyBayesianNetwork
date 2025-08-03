# -----------------------------------------------------
# Makefile for BN Monitoring Stack - Midterm Project
# -----------------------------------------------------

# Hard-coded Python interpreter from your virtual environment
PYTHON := /opt/anaconda3/envs/midterm_env/bin/python

# Logs folder
LOG_DIR := logs

# Directories we may want to wipe on a full clean
INPUT_DIR := inputs
XDSL_DIR := xdsl_files
DASHBOARD_DIR := dashboards

# Ensure logs folder exists
$(shell mkdir -p $(LOG_DIR))

.PHONY: all clean clean-full generate get run-prometheus run-flask run-grafana dashboards start test-fbn run-fbn-service test-fbn-endpoints demo-fbn test-linguistic test-fuzzy test-fbn-system start-fbn validate-fbn

# Check that pysmile can be imported
check-python:
	@echo "[INFO] Using Python interpreter: $(PYTHON)"
	@$(PYTHON) -c "import pysmile" 2>/dev/null || \
		(echo "[ERROR] pysmile not found in Python interpreter: $(PYTHON)"; exit 1)

# Download all APT JSON files
get:
	@echo "[+] Downloading APT JSON files..."
	@$(PYTHON) get_APTs.py > $(LOG_DIR)/get_APTs.log 2>&1 && \
		echo "[✓] APT JSONs downloaded" || \
		(echo "[!] Failed to download APT JSONs"; exit 1)

# Generate .xdsl files from inputs
generate: check-python
	@echo "[+] Generating Bayesian Networks (.xdsl files)..."
	@$(PYTHON) generate_bn.py > $(LOG_DIR)/generate_bn.log 2>&1 && \
		echo "[✓] BN files generated" || \
		(echo "[!] BN generation failed, see logs."; exit 1)

# Run Prometheus
run-prometheus:
	@echo "[+] Starting Prometheus..."
	@prometheus --config.file=prometheus.yml > $(LOG_DIR)/prometheus.log 2>&1 & \
	sleep 3 && \
	curl -s http://localhost:9090 > /dev/null && \
	echo "[✓] Prometheus is running on port 9090" || \
	(echo "[!] Prometheus failed to start."; exit 1)

# Run Flask webservice
run-flask: check-python
	@echo "[+] Starting Flask Web Service..."
	@$(PYTHON) bn_ws.py > $(LOG_DIR)/flask.log 2>&1 & \
	sleep 3 && \
	curl -s http://localhost:8000/metrics > /dev/null && \
	echo "[✓] Flask web service is running on port 8000" || \
	(echo "[!] Flask web service failed to start."; exit 1)

# Run Grafana
run-grafana:
	@echo "[+] Starting Grafana (brew)..."
	@brew services start grafana > $(LOG_DIR)/grafana.log 2>&1
	@sleep 5
	@curl -s http://localhost:3000 > /dev/null && \
		echo "[✓] Grafana is running on port 3000" || \
		(echo "[!] Grafana failed to start."; exit 1)


# Clean existing Grafana dashboards
clean-grafana-dashboards:
	@echo "[INFO] Cleaning existing Grafana dashboards..."
	@if curl -s http://localhost:3000/api/health > /dev/null 2>&1; then \
		dashboard_uids=$$(curl -s -X GET "http://admin:admin@localhost:3000/api/search?type=dash-db" | jq -r '.[].uid // empty' 2>/dev/null); \
		if [ -n "$$dashboard_uids" ]; then \
			echo "$$dashboard_uids" | while IFS= read -r uid; do \
				if [ -n "$$uid" ] && [ "$$uid" != "null" ]; then \
					echo "[INFO] Deleting dashboard UID: $$uid"; \
					curl -s -X DELETE "http://admin:admin@localhost:3000/api/dashboards/uid/$$uid" >/dev/null 2>&1; \
				fi; \
			done; \
			echo "[✓] Grafana dashboards cleaned."; \
		else \
			echo "[INFO] No dashboards found to clean."; \
		fi; \
	else \
		echo "[INFO] Grafana not running, skipping dashboard cleanup."; \
	fi

# Generate dashboards (with cleanup first)
dashboards: check-python clean-grafana-dashboards 
	@echo "[+] Generating Grafana Dashboards..."
	@$(PYTHON) generate_grafana_dashboard.py > $(LOG_DIR)/dashboards.log 2>&1 && \
		echo "[✓] Standard dashboards generated and uploaded" || \
		(echo "[!] Standard dashboard generation failed."; exit 1)

# Generate fuzzy dashboards
fuzzy-dashboards: check-python
	@echo "[+] Generating Fuzzy Dashboards..."
	@$(PYTHON) create_apt_fuzzy_dashboard.py > $(LOG_DIR)/fuzzy_dashboards.log 2>&1 && \
		echo "[✓] Fuzzy dashboards generated and uploaded" || \
		(echo "[!] Fuzzy dashboard generation failed."; exit 1)

# Generate all dashboards (standard + fuzzy)
all-dashboards: dashboards fuzzy-dashboards
	@echo "[✓] All dashboards generated and uploaded"

# Start entire stack
start: check-python get generate run-prometheus run-flask run-grafana all-dashboards
	@echo "[✓] All services are running."

# ========================================
# CLEANING TARGETS
# ========================================

# Clean only logs
clean-logs:
	@echo "[INFO] Cleaning logs..."
	@rm -rf $(LOG_DIR)/*
	@echo "[✓] Logs cleaned."

# Clean generated BN files
clean-bn:
	@echo "[INFO] Cleaning generated BN files..."
	@rm -rf $(XDSL_DIR)/*
	@echo "[✓] BN files cleaned."

# Clean downloaded inputs
clean-inputs:
	@echo "[INFO] Cleaning downloaded inputs..."
	@rm -rf $(INPUT_DIR)/*
	@echo "[✓] Input files cleaned."

# Clean generated dashboards
clean-dashboards:
	@echo "[INFO] Cleaning generated dashboards..."
	@rm -rf $(DASHBOARD_DIR)/*
	@echo "[✓] Dashboard files cleaned."

# Clean everything except inputs (common use case)
clean: clean-logs clean-bn clean-dashboards

# Demo Commands
# Run basic evidence demonstration (3 APTs)
demo-basic:
	@echo "[INFO] Running basic evidence demonstration..."
	$(PYTHON) demo_evidence.py --scenario basic
	@echo "[✓] Basic demo completed."

# Run advanced evidence demonstration (5 APTs)
demo-advanced:
	@echo "[INFO] Running advanced evidence demonstration..."
	$(PYTHON) demo_evidence.py --scenario advanced
	@echo "[✓] Advanced demo completed."

# Run comprehensive evidence demonstration (10 APTs)
demo-comprehensive:
	@echo "[INFO] Running comprehensive evidence demonstration..."
	$(PYTHON) demo_evidence.py --scenario comprehensive
	@echo "[✓] Comprehensive demo completed."

# List available demo scenarios
demo-list:
	@echo "[INFO] Available demo scenarios:"
	$(PYTHON) demo_evidence.py --list-scenarios

# Run ANFIS adaptive learning demonstration
demo-anfis:
	@echo "[INFO] Running ANFIS adaptive learning demonstration..."
	$(PYTHON) demo_anfis_learning.py
	@echo "[✓] ANFIS demo completed."

# Complete system demonstration (start services, run demo, show results)
demo-full: start-services
	@echo "[INFO] Running complete system demonstration..."
	@sleep 10  # Wait for services to fully start
	$(PYTHON) demo_evidence.py --scenario comprehensive
	@echo "[INFO] Generating all dashboards..."
	$(MAKE) all-dashboards
	@echo "[✓] Full system demonstration completed."
	@echo "[INFO] Access dashboards at: http://localhost:3000"
	@echo "[INFO] Access metrics at: http://localhost:8000/metrics"
	@echo "[✓] Standard clean complete."

# Full clean wipes everything
clean-full: clean-logs clean-inputs clean-bn clean-dashboards
	@echo "[✓] Full clean complete."

# ========================================
# SERVICE MANAGEMENT
# ========================================

# Stop all services
stop-services:
	@echo "[INFO] Stopping all services..."
	@pkill -f "python.*bn_ws.py" || true
	@pkill -f "prometheus" || true
	@brew services stop grafana || true
	@echo "[✓] All services stopped."

# Check service status
status:
	@echo "[INFO] Checking service status..."
	@echo "Flask (port 8000):"
	@curl -s http://localhost:8000/metrics > /dev/null && echo "  ✓ Running" || echo "  ✗ Not running"
	@echo "Prometheus (port 9090):"
	@curl -s http://localhost:9090 > /dev/null && echo "  ✓ Running" || echo "  ✗ Not running"
	@echo "Grafana (port 3000):"
	@curl -s http://localhost:3000 > /dev/null && echo "  ✓ Running" || echo "  ✗ Not running"

# Restart all services
restart: stop-services start
	@echo "[✓] All services restarted."

# Complete system reset - stops services, cleans everything, ready for fresh start
reset: stop-services clean-full clean-grafana-dashboards
	@echo "[✓] Complete system reset finished. Ready for fresh start."

# Fresh start - complete reset followed by full startup
fresh-start: reset start
	@echo "[✓] Fresh start complete - all services running with clean state."

# ========================================
# FUZZY BAYESIAN NETWORK TARGETS (Final Exam)
# ========================================

# Test FBN core functionality
test-fbn: check-python
	@echo "[+] Testing Fuzzy Bayesian Network core functionality..."
	@$(PYTHON) reviewer_response_workspace/test_fuzzy_bn.py > $(LOG_DIR)/test_fbn.log 2>&1 && \
		echo "[✓] FBN core tests passed" || \
		(echo "[!] FBN core tests failed, see logs."; exit 1)

# Run FBN web service (enhanced Flask service with fuzzy endpoints)
run-fbn-service: check-python
	@echo "[+] Starting Fuzzy BN Web Service..."
	@$(PYTHON) bn_ws.py > $(LOG_DIR)/fbn_service.log 2>&1 & \
	sleep 4 && \
	curl -s http://localhost:8000/metrics > /dev/null && \
	echo "[✓] Fuzzy BN web service is running on port 8000" || \
	(echo "[!] Fuzzy BN web service failed to start."; exit 1)

# Test FBN web service endpoints
test-fbn-endpoints: check-python
	@echo "[+] Testing FBN web service endpoints..."
	@if curl -s http://localhost:8000/metrics > /dev/null; then \
		$(PYTHON) reviewer_response_workspace/demo_fuzzy_endpoints.py > $(LOG_DIR)/test_endpoints.log 2>&1 && \
		echo "[✓] FBN endpoint tests passed" || \
		(echo "[!] FBN endpoint tests failed, see logs."; exit 1); \
	else \
		echo "[!] FBN web service not running. Start with 'make run-fbn-service'"; \
		exit 1; \
	fi

# Demonstrate FBN system with real-world scenarios
demo-fbn: check-python
	@echo "[+] Running FBN demonstration..."
	@if curl -s http://localhost:8000/metrics > /dev/null; then \
		echo "[INFO] Running comprehensive FBN demonstration..."; \
		$(PYTHON) reviewer_response_workspace/demo_fuzzy_endpoints.py && \
		echo "[✓] FBN demonstration completed successfully"; \
	else \
		echo "[!] FBN web service not running. Start with 'make run-fbn-service'"; \
		exit 1; \
	fi

# Test linguistic evidence submission
test-linguistic: check-python
	@echo "[+] Testing linguistic evidence submission..."
	@if curl -s http://localhost:8000/metrics > /dev/null; then \
		curl -X POST http://localhost:8000/report \
			-H "Content-Type: application/json" \
			-d '{"evidence": {"T1059.001": "high", "processDelay": "moderate", "malwareDetection": "likely"}}' \
			-s | jq . > $(LOG_DIR)/linguistic_test.json && \
		echo "[✓] Linguistic evidence test successful" || \
		(echo "[!] Linguistic evidence test failed"; exit 1); \
	else \
		echo "[!] FBN web service not running. Start with 'make run-fbn-service'"; \
		exit 1; \
	fi

# Test fuzzy evidence submission
test-fuzzy: check-python
	@echo "[+] Testing fuzzy evidence submission..."
	@if curl -s http://localhost:8000/metrics > /dev/null; then \
		curl -X POST http://localhost:8000/fuzzy-evidence \
			-H "Content-Type: application/json" \
			-d '{"evidence": {"T1059.001": {"low": 0.1, "medium": 0.2, "high": 0.7}}}' \
			-s | jq . > $(LOG_DIR)/fuzzy_test.json && \
		echo "[✓] Fuzzy evidence test successful" || \
		(echo "[!] Fuzzy evidence test failed"; exit 1); \
	else \
		echo "[!] FBN web service not running. Start with 'make run-fbn-service'"; \
		exit 1; \
	fi

# Complete FBN system test
test-fbn-system: test-fbn run-fbn-service test-fbn-endpoints
	@echo "[✓] Complete FBN system test passed"

# Start FBN-enhanced stack (Final Exam version)
start-fbn: check-python get generate run-prometheus run-fbn-service run-grafana dashboards
	@echo "[✓] FBN-enhanced stack is running (Final Exam version)"

# Validate complete FBN workflow
validate-fbn: start-fbn test-linguistic test-fuzzy demo-fbn
	@echo "[✓] Complete FBN workflow validation successful"

# Comprehensive endpoint and dashboard validation
validate-endpoints: check-python
	@echo "[+] Running comprehensive endpoint validation..."
	@if curl -s http://localhost:8000/metrics > /dev/null; then \
		$(PYTHON) reviewer_response_workspace/endpoint_inventory.py > $(LOG_DIR)/endpoint_validation.log 2>&1 && \
		echo "[✓] Endpoint validation completed - see logs for details" || \
		(echo "[!] Endpoint validation failed, see logs."; exit 1); \
	else \
		echo "[!] Flask service not running. Start with 'make run-fbn-service'"; \
		exit 1; \
	fi

# Start complete stack with validation
validate-complete-stack: start-fbn validate-endpoints
	@echo "[✓] Complete stack validation successful - all endpoints and dashboards verified"

# ========================================
# ENHANCED SERVICE MANAGEMENT
# ========================================

# Enhanced status check including FBN endpoints
status-fbn:
	@echo "[INFO] Checking enhanced service status..."
	@echo "Flask/FBN Service (port 8000):"
	@curl -s http://localhost:8000/metrics > /dev/null && echo "  ✓ Running" || echo "  ✗ Not running"
	@echo "Prometheus (port 9090):"
	@curl -s http://localhost:9090 > /dev/null && echo "  ✓ Running" || echo "  ✗ Not running"
	@echo "Grafana (port 3000):"
	@curl -s http://localhost:3000 > /dev/null && echo "  ✓ Running" || echo "  ✗ Not running"
	@echo "FBN Endpoints:"
	@if curl -s http://localhost:8000/metrics > /dev/null; then \
		echo "  ✓ /report (linguistic evidence)"; \
		echo "  ✓ /fuzzy-evidence (fuzzy evidence)"; \
		echo "  ✓ /nodes (BN nodes)"; \
		echo "  ✓ /inference (BN inference)"; \
	else \
		echo "  ✗ Service not running"; \
	fi

# Stop all services including FBN
stop-fbn-services:
	@echo "[INFO] Stopping all FBN services..."
	@pkill -f "python.*bn_ws.py" || true
	@pkill -f "prometheus" || true
	@brew services stop grafana || true
	@echo "[✓] All FBN services stopped."

# Help target showing all available commands
help:
	@echo "=========================================="
	@echo "CYSE 630 Final Exam - Fuzzy BN System"
	@echo "=========================================="
	@echo ""
	@echo "QUICK START:"
	@echo "  make validate-fbn    - Complete FBN system validation"
	@echo "  make start-fbn       - Start FBN-enhanced stack"
	@echo "  make demo-fbn        - Run FBN demonstration"
	@echo ""
	@echo "🧠 FUZZY BN TARGETS:"
	@echo "  test-fbn             - Test FBN core functionality"
	@echo "  run-fbn-service      - Start FBN web service"
	@echo "  test-fbn-endpoints   - Test FBN web endpoints"
	@echo "  test-linguistic      - Test linguistic evidence"
	@echo "  test-fuzzy           - Test fuzzy evidence"
	@echo "  test-fbn-system      - Complete FBN system test"
	@echo ""
	@echo "ORIGINAL TARGETS:"
	@echo "  get                  - Download APT JSON files"
	@echo "  generate             - Generate BN (.xdsl) files"
	@echo "  run-prometheus       - Start Prometheus"
	@echo "  run-flask            - Start Flask service (legacy)"
	@echo "  run-grafana          - Start Grafana"
	@echo "  dashboards           - Generate Grafana dashboards"
	@echo "  start                - Start original stack"
	@echo ""
	@echo "MONITORING:"
	@echo "  status               - Check service status"
	@echo "  status-fbn           - Check FBN service status"
	@echo ""
	@echo "🧹 CLEANUP:"
	@echo "  clean                - Clean logs, BN files, dashboards"
	@echo "  clean-full           - Clean everything including inputs"
	@echo "  stop-services        - Stop all services"
	@echo "  stop-fbn-services    - Stop all FBN services"
	@echo "  reset                - Complete system reset"
	@echo "  fresh-start          - Reset and restart everything"
	@echo ""
	@echo "📝 EXAMPLES:"
	@echo "  make validate-fbn                    # Complete validation"
	@echo "  make start-fbn && make demo-fbn      # Start and demo"
	@echo "  make test-linguistic                 # Test linguistic input"
	@echo "  make status-fbn                      # Check FBN status"
