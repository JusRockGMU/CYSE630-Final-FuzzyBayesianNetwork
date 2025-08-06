# =====================================================
# CYSE 630 Final Project - Fuzzy Bayesian Network System
# =====================================================

# Python interpreter from virtual environment
PYTHON := /opt/anaconda3/envs/midterm_env/bin/python

# Project directories
LOG_DIR := logs
INPUT_DIR := inputs
XDSL_DIR := xdsl_files
DASHBOARD_DIR := dashboards

# Ensure logs folder exists
$(shell mkdir -p $(LOG_DIR))

.PHONY: all clean get generate start-services stop-services dashboards demo-basic demo-advanced demo-comprehensive demo-anfis demo-full demo-list status help

# ========================================
# CORE SYSTEM TARGETS
# ========================================

# Check Python environment
check-python:
	@echo "[INFO] Checking Python environment..."
	@$(PYTHON) -c "import pysmile" 2>/dev/null || \
		(echo "[ERROR] pysmile not found. Please activate midterm_env."; exit 1)
	@echo "[SUCCESS] Python environment ready"

# Download APT data files
get: check-python
	@echo "[INFO] Downloading APT JSON files..."
	@$(PYTHON) get_APTs.py > $(LOG_DIR)/get_APTs.log 2>&1 && \
		echo "[SUCCESS] APT data downloaded" || \
		(echo "[ERROR] Failed to download APT data"; exit 1)

# Generate Bayesian Network files
generate: check-python
	@echo "[INFO] Generating Bayesian Networks..."
	@$(PYTHON) generate_bn.py > $(LOG_DIR)/generate_bn.log 2>&1 && \
		echo "[SUCCESS] Bayesian Networks generated" || \
		(echo "[ERROR] BN generation failed"; exit 1)

# Start all services
start-services: check-python get generate
	@echo "[INFO] Starting Fuzzy Bayesian Network System..."
	@echo "[INFO] Starting Prometheus..."
	@prometheus --config.file=prometheus.yml > $(LOG_DIR)/prometheus.log 2>&1 &
	@sleep 3
	@echo "[INFO] Starting Flask web service..."
	@$(PYTHON) bn_ws.py > $(LOG_DIR)/flask.log 2>&1 &
	@sleep 3
	@echo "[INFO] Starting Grafana..."
	@brew services start grafana > $(LOG_DIR)/grafana.log 2>&1
	@sleep 5
	@echo "[SUCCESS] All services started successfully"
	@echo "[INFO] Access points:"
	@echo "  • Flask API: http://localhost:8000"
	@echo "  • Prometheus: http://localhost:9090"
	@echo "  • Grafana: http://localhost:3000 (admin/admin)"

# Stop all services
stop-services:
	@echo "[INFO] Stopping all services..."
	@pkill -f "python.*bn_ws.py" || true
	@pkill -f "prometheus" || true
	@brew services stop grafana || true
	@echo "[SUCCESS] All services stopped"

# Restart Flask service only (clears all evidence)
restart-flask:
	@echo "[INFO] Restarting Flask service to clear evidence..."
	@pkill -f "python.*bn_ws.py" || true
	@sleep 2
	@$(PYTHON) bn_ws.py > $(LOG_DIR)/flask.log 2>&1 &
	@sleep 3
	@echo "[SUCCESS] Flask restarted - all evidence cleared"
	@echo "[INFO] Prometheus and Grafana remain running"
	@echo "[INFO] Flask API: http://localhost:8000"

# ========================================
# DASHBOARD GENERATION
# ========================================

# Generate all dashboards
dashboards: check-python
	@echo "[INFO] Generating Grafana dashboards..."
	@echo "[INFO] Creating standard dashboards..."
	@$(PYTHON) generate_grafana_dashboard.py > $(LOG_DIR)/dashboards.log 2>&1 && \
		echo "[SUCCESS] Standard dashboards created" || \
		(echo "[ERROR] Standard dashboard generation failed"; exit 1)
	@echo "[INFO] Creating fuzzy APT dashboards..."
	@$(PYTHON) create_apt_fuzzy_dashboard.py > $(LOG_DIR)/fuzzy_dashboards.log 2>&1 && \
		echo "[SUCCESS] Fuzzy dashboards created" || \
		(echo "[ERROR] Fuzzy dashboard generation failed"; exit 1)
	@echo "[SUCCESS] All dashboards generated successfully"

# Complete system setup (start services + generate dashboards)
all: start-services dashboards
	@echo "[SUCCESS] Fuzzy Bayesian Network System ready"
	@echo "[INFO] System is now running with all dashboards available"

# ========================================
# CLEANING TARGETS
# ========================================

# Clean only logs
clean-logs:
	@echo "[INFO] Cleaning logs..."
	@rm -rf $(LOG_DIR)/*
	@echo "[SUCCESS] Logs cleaned"

# Clean generated BN files
clean-bn:
	@echo "[INFO] Cleaning generated BN files..."
	@rm -rf $(XDSL_DIR)/*
	@echo "[SUCCESS] BN files cleaned"

# Clean downloaded inputs
clean-inputs:
	@echo "[INFO] Cleaning downloaded inputs..."
	@rm -rf $(INPUT_DIR)/*
	@echo "[SUCCESS] Input files cleaned"

# Clean generated dashboards (local files and Grafana)
clean-dashboards:
	@echo "[INFO] Cleaning generated dashboards..."
	@echo "[INFO] Removing local dashboard files..."
	@rm -rf $(DASHBOARD_DIR)/*
	@echo "[INFO] Cleaning dashboards from Grafana..."
	@$(PYTHON) -c "import requests; r=requests.get('http://localhost:3000/api/search?type=dash-db',auth=('admin','admin')); dashboards=r.json() if r.status_code==200 else []; [requests.delete(f'http://localhost:3000/api/dashboards/uid/{d[\"uid\"]}',auth=('admin','admin')) for d in dashboards if d.get('uid')]; print(f'[SUCCESS] Removed {len(dashboards)} dashboards from Grafana')" 2>/dev/null || echo "[WARNING] Could not clean Grafana dashboards"
	@echo "[SUCCESS] Dashboard files cleaned"

# Clean Prometheus data
clean-data:
	@echo "[INFO] Cleaning Prometheus data..."
	@rm -rf data/*
	@echo "[SUCCESS] Prometheus data cleaned"

# Clean everything except inputs (common use case)
clean: clean-logs clean-bn clean-inputs clean-dashboards clean-data

# Demo Commands
# Run basic evidence demonstration (3 APTs)
demo-basic:
	@echo "[INFO] Running basic evidence demonstration..."
	$(PYTHON) demo_evidence.py --scenario basic
	@echo "[SUCCESS] Basic demo completed"

# Run advanced evidence demonstration (5 APTs)
demo-advanced:
	@echo "[INFO] Running advanced evidence demonstration..."
	$(PYTHON) demo_evidence.py --scenario advanced
	@echo "[SUCCESS] Advanced demo completed"

# Run comprehensive evidence demonstration (10 APTs)
demo-comprehensive:
	@echo "[INFO] Running comprehensive evidence demonstration..."
	$(PYTHON) demo_evidence.py --scenario comprehensive
	@echo "[SUCCESS] Comprehensive demo completed"

# List available demo scenarios
demo-list:
	@echo "[INFO] Available demo scenarios:"
	$(PYTHON) demo_evidence.py --list-scenarios

# Run ANFIS adaptive learning demonstration
demo-anfis:
	@echo "[INFO] Running ANFIS adaptive learning demonstration..."
	$(PYTHON) demo_anfis_learning.py
	@echo "[SUCCESS] ANFIS demo completed"

# Complete system demonstration (start services, run demo, show results)
demo-full: start-services
	@echo "[INFO] Running complete system demonstration..."
	@sleep 10  # Wait for services to fully start
	$(PYTHON) demo_evidence.py --scenario comprehensive
	@echo "[INFO] Generating all dashboards..."
	$(MAKE) dashboards
	@echo "[SUCCESS] Full system demonstration completed"
	@echo "[INFO] Access dashboards at: http://localhost:3000"
	@echo "[INFO] Access metrics at: http://localhost:8000/metrics"

# ========================================
# SYSTEM MANAGEMENT
# ========================================

# Check service status
status:
	@echo "[INFO] Checking service status..."
	@echo "Flask API (port 8000):"
	@curl -s http://localhost:8000/metrics > /dev/null && echo "  [RUNNING]" || echo "  [STOPPED]"
	@echo "Prometheus (port 9090):"
	@curl -s http://localhost:9090 > /dev/null && echo "  [RUNNING]" || echo "  [STOPPED]"
	@echo "Grafana (port 3000):"
	@curl -s http://localhost:3000 > /dev/null && echo "  [RUNNING]" || echo "  [STOPPED]"

# Full clean (everything except inputs)
clean-full: clean-logs clean-bn clean-dashboards clean-data
	@echo "[SUCCESS] Full clean completed"

# Complete system reset (stop services + full clean)
reset: stop-services clean
	@echo "[SUCCESS] Complete system reset completed"
	@echo "[INFO] All services stopped and all data cleaned"
	@echo "[INFO] Run 'make all' to restart the system"

# ========================================
# HELP
# ========================================

# Show available commands
help:
	@echo "=========================================="
	@echo "CYSE 630 Final - Fuzzy Bayesian Network"
	@echo "=========================================="
	@echo ""
	@echo "QUICK START:"
	@echo "  make all             - Start complete system"
	@echo "  make demo-full       - Full system demonstration"
	@echo ""
	@echo "SYSTEM COMMANDS:"
	@echo "  make start-services  - Start all services"
	@echo "  make stop-services   - Stop all services"
	@echo "  make restart-flask   - Restart Flask only (clears evidence)"
	@echo "  make status          - Check service status"
	@echo "  make dashboards      - Generate Grafana dashboards"
	@echo ""
	@echo "DATA MANAGEMENT:"
	@echo "  make get             - Download APT data"
	@echo "  make generate        - Generate Bayesian Networks"
	@echo ""
	@echo "DEMONSTRATIONS:"
	@echo "  make demo-basic      - Basic demo (3 APTs)"
	@echo "  make demo-advanced   - Advanced demo (5 APTs)"
	@echo "  make demo-comprehensive - Comprehensive demo (10 APTs)"
	@echo "  make demo-anfis      - ANFIS learning demo"
	@echo "  make demo-list       - List available scenarios"
	@echo ""
	@echo "CLEANUP:"
	@echo "  make clean           - Clean logs, BN files, dashboards, data"
	@echo "  make clean-full      - Complete cleanup"
	@echo ""
	@echo "ACCESS POINTS:"
	@echo "  Flask API:    http://localhost:8000"
	@echo "  Prometheus:   http://localhost:9090"
	@echo "  Grafana:      http://localhost:3000 (admin/admin)"
	@echo ""

default: help
