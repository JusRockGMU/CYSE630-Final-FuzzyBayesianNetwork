#!/usr/bin/env python3
"""
Bayesian Network Web Service

Flask-based web service that serves Bayesian Network inference capabilities
for cybersecurity attack flow analysis. Provides REST API endpoints for:
- Evidence submission and belief updates
- Node querying and inference results
- Prometheus metrics export
- Inference logging and snapshots
- Fuzzy/Linguistic evidence processing (Final Exam Extension)

Endpoints:
- GET /nodes: List all nodes in all BN networks
- POST /evidence: Submit evidence and get updated beliefs
- POST /report: Submit linguistic evidence (Final Exam)
- POST /fuzzy-evidence: Submit fuzzy evidence (Final Exam)
- GET /inference: Get current belief states for all networks
- GET /log: Retrieve inference history log
- GET /metrics: Prometheus metrics endpoint

Author: CYSE 630 Midterm Project (Extended for Final)
Date: 2025
"""

import os
import pysmile
import pysmile_license
import json
import time
import logging
from datetime import datetime
from flask import Flask, request, jsonify
from prometheus_client import generate_latest, Gauge, Counter, Histogram, CONTENT_TYPE_LATEST

# Import our new Fuzzy BN module
from fuzzy_bn import FuzzyBayesianNetwork, create_default_fbn, validate_linguistic_evidence

app = Flask(__name__)

# -----------------------------
# LOGGING CONFIGURATION
# -----------------------------

# Configure structured logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join('logs', 'bn_service.log')),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('BN_Service')

def log_info(message):
    """Log informational message with timestamp"""
    logger.info(f"[BN_SERVICE] {message}")

def log_error(message, error=None):
    """Log error message with optional exception details"""
    if error:
        logger.error(f"[BN_SERVICE] {message}: {str(error)}")
    else:
        logger.error(f"[BN_SERVICE] {message}")

def log_debug(message):
    """Log debug message"""
    logger.debug(f"[BN_SERVICE] {message}")

# -----------------------------
# CONSTANTS
# -----------------------------

# File and directory constants
BN_FOLDER = "xdsl_files"
APT_NODE_SUFFIX = "Occurred"
LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "inference_log.json")

# Network loading constants
MAX_NETWORKS = 100  # Safety limit for network loading

# -----------------------------
# LOAD ALL BNs AND INITIALIZE FBN
# -----------------------------

nets = {}
apt_nodes = {}

# Initialize Fuzzy Bayesian Network
fbn = create_default_fbn()
log_info("Fuzzy Bayesian Network initialized")

if os.path.exists(BN_FOLDER):
    xdsl_files = [f for f in os.listdir(BN_FOLDER) if f.endswith(".xdsl")]
    log_info(f"Found {len(xdsl_files)} BN files in {BN_FOLDER}")
    
    for i, file in enumerate(xdsl_files[:MAX_NETWORKS]):
        try:
            apt_name = file.replace(".xdsl", "")
            net = pysmile.Network()
            net.read_file(os.path.join(BN_FOLDER, file))
            nets[apt_name] = net
            log_info(f"Loaded BN {i+1}/{len(xdsl_files[:MAX_NETWORKS])}: {apt_name}")
        except Exception as e:
            log_error(f"Failed to load BN file {file}", e)
    
    log_info(f"Successfully loaded {len(nets)} Bayesian Networks")
else:
    log_error(f"BN directory {BN_FOLDER} not found!")
    print(f"Warning: {BN_FOLDER} directory not found!")

# Build APT node mapping
for apt_name, net in nets.items():
    root_node = f"{apt_name}{APT_NODE_SUFFIX}"
    found = False
    
    handle = net.get_first_node()
    while handle >= 0:
        name = net.get_node_name(handle)
        if name == root_node:
            found = True
            break
        handle = net.get_next_node(handle)
    
    if found:
        apt_nodes[apt_name] = root_node

log_info(f"Mapped {len(apt_nodes)} APT root nodes from {len(nets)} networks")

# -----------------------------
# PROMETHEUS METRICS
# -----------------------------

apt_gauges = {}
for apt_name in nets.keys():
    gauge_name = f"bn_{apt_name}{APT_NODE_SUFFIX}"
    apt_gauges[apt_name] = Gauge(
        gauge_name,
        f"Belief that {apt_name} occurred (TRUE probability)"
    )

node_gauges = {}

def get_node_gauge(node_name):
    """Get or create a Prometheus gauge for a BN node"""
    if node_name not in node_gauges:
        metric_name = f"bn_{node_name.replace('.', '_').replace('-', '_')}"
        node_gauges[node_name] = Gauge(
            metric_name,
            f"Belief (TRUE probability) for evidence node {node_name} across all BNs"
        )
    return node_gauges[node_name]

def update_apt_fuzzy_metrics(fuzzy_evidence, apt_results):
    """Update APT-specific fuzzy metrics for dashboard visualization"""
    try:
        # For each APT, convert the Occurred node probability to fuzzy memberships
        for apt_name, node_beliefs in apt_results.items():
            if not node_beliefs:
                continue
            
            # Get the APT Occurred node probability
            occurred_node = f"{apt_name}Occurred"
            apt_probability = 0.0
            
            # Find the Occurred node probability in the results
            if occurred_node in node_beliefs:
                values = node_beliefs[occurred_node]
                if values and len(values) > 1:
                    apt_probability = values[1]  # TRUE probability
            else:
                # If Occurred node not found, calculate average risk from all nodes in this APT
                total_prob = 0.0
                node_count = 0
                for node_name, node_values in node_beliefs.items():
                    if node_values and len(node_values) > 1:
                        total_prob += node_values[1]  # TRUE probability
                        node_count += 1
                
                if node_count > 0:
                    apt_probability = total_prob / node_count
                else:
                    apt_probability = 0.0
            
            # Convert single probability to fuzzy membership degrees
            # Using triangular membership functions
            if apt_probability <= 0.33:
                # Low region (0.0 - 0.33)
                low_membership = 1.0 - (apt_probability / 0.33)
                medium_membership = apt_probability / 0.33
                high_membership = 0.0
            elif apt_probability <= 0.67:
                # Medium region (0.33 - 0.67)
                low_membership = 0.0
                medium_membership = 1.0 - abs(apt_probability - 0.5) / 0.17
                high_membership = (apt_probability - 0.33) / 0.34
            else:
                # High region (0.67 - 1.0)
                low_membership = 0.0
                medium_membership = (1.0 - apt_probability) / 0.33
                high_membership = (apt_probability - 0.67) / 0.33
            
            # Normalize to ensure they sum to 1.0
            total = low_membership + medium_membership + high_membership
            if total > 0:
                low_membership /= total
                medium_membership /= total
                high_membership /= total
            
            # Update APT-specific fuzzy metrics
            APT_FUZZY_MEMBERSHIP_LOW.labels(apt_name=apt_name).set(low_membership)
            APT_FUZZY_MEMBERSHIP_MEDIUM.labels(apt_name=apt_name).set(medium_membership)
            APT_FUZZY_MEMBERSHIP_HIGH.labels(apt_name=apt_name).set(high_membership)
            
            # Calculate overall risk level (weighted average favoring high membership)
            risk_level = (low_membership * 0.1) + (medium_membership * 0.3) + (high_membership * 0.6)
            APT_FUZZY_RISK_LEVEL.labels(apt_name=apt_name).set(risk_level)
            
            # Calculate defuzzified crisp risk value using centroid method
            fuzzy_memberships = {
                "low": low_membership,
                "medium": medium_membership, 
                "high": high_membership
            }
            
            # Use FBN defuzzification to get crisp risk value
            # Use a simple centroid calculation if risk variable not available
            if "risk" in fbn.fuzzy_variables:
                risk_variable = fbn.fuzzy_variables["risk"]
                defuzzified_risk = risk_variable.defuzzify(fuzzy_memberships, method="centroid")
            else:
                # Fallback: simple weighted average for defuzzification
                defuzzified_risk = (low_membership * 0.1) + (medium_membership * 0.5) + (high_membership * 0.9)
            APT_DEFUZZIFIED_RISK.labels(apt_name=apt_name).set(defuzzified_risk)
            
            log_info(f"Updated APT {apt_name} fuzzy metrics from probability {apt_probability:.3f}: L={low_membership:.3f}, M={medium_membership:.3f}, H={high_membership:.3f}, Defuzzified={defuzzified_risk:.3f}")
                
    except Exception as e:
        log_error("Error updating APT fuzzy metrics", e)

EVIDENCE_REQUESTS_TOTAL = Counter(
    "evidence_requests_total",
    "Total number of POST requests to /evidence"
)

EVIDENCE_REQUEST_DURATION = Histogram(
    "evidence_request_duration_seconds",
    "Time spent processing /evidence requests"
)

# NEW: Fuzzy-specific metrics for Final Exam
FUZZY_EVIDENCE_REQUESTS_TOTAL = Counter(
    "fuzzy_evidence_requests_total",
    "Total number of POST requests to /fuzzy-evidence"
)

LINGUISTIC_EVIDENCE_REQUESTS_TOTAL = Counter(
    "linguistic_evidence_requests_total", 
    "Total number of POST requests to /report (linguistic evidence)"
)

FUZZY_MEMBERSHIP_LOW = Gauge(
    "fuzzy_membership_low",
    "Low membership degrees for fuzzy evidence",
    ["node_name"]
)

FUZZY_MEMBERSHIP_MEDIUM = Gauge(
    "fuzzy_membership_medium",
    "Medium membership degrees for fuzzy evidence", 
    ["node_name"]
)

FUZZY_MEMBERSHIP_HIGH = Gauge(
    "fuzzy_membership_high",
    "High membership degrees for fuzzy evidence",
    ["node_name"]
)

CRISP_EVIDENCE_VALUE = Gauge(
    "crisp_evidence_value",
    "Crisp evidence values after fuzzy-to-crisp conversion",
    ["node_name"]
)

FUZZY_CONVERSION_ACCURACY = Gauge(
    "fuzzy_conversion_accuracy",
    "Accuracy of fuzzy-to-crisp conversion process"
)

ANFIS_LEARNING_ITERATIONS = Counter(
    "anfis_learning_iterations_total",
    "Total ANFIS adaptive learning iterations"
)

LINGUISTIC_TERMS_PROCESSED = Counter(
    "linguistic_terms_processed_total",
    "Total linguistic terms processed",
    ["node_name", "linguistic_term"]
)

# APT-specific fuzzy metrics for dashboard visualization
APT_FUZZY_MEMBERSHIP_LOW = Gauge(
    "apt_fuzzy_membership_low",
    "APT-level Low membership degrees aggregated from evidence",
    ["apt_name"]
)

APT_FUZZY_MEMBERSHIP_MEDIUM = Gauge(
    "apt_fuzzy_membership_medium", 
    "APT-level Medium membership degrees aggregated from evidence",
    ["apt_name"]
)

APT_FUZZY_MEMBERSHIP_HIGH = Gauge(
    "apt_fuzzy_membership_high",
    "APT-level High membership degrees aggregated from evidence", 
    ["apt_name"]
)

APT_FUZZY_RISK_LEVEL = Gauge(
    "apt_fuzzy_risk_level",
    "Overall fuzzy risk level for each APT (0-1 scale)",
    ["apt_name"]
)

APT_DEFUZZIFIED_RISK = Gauge(
    "apt_defuzzified_risk",
    "Defuzzified crisp risk value for each APT (0.0-1.0 scale)",
    ["apt_name"]
)

# -----------------------------
# INITIALIZE METRICS
# -----------------------------

print("[INFO] Performing initial belief update to populate Prometheus metrics...")

# Initialize fuzzy membership metrics for all nodes
def update_all_node_fuzzy_metrics():
    """Convert all BN node probabilities to fuzzy membership degrees"""
    try:
        # Get all node probabilities across all BNs
        all_node_probs = {}
        
        for apt, net in nets.items():
            handle = net.get_first_node()
            while handle >= 0:
                name = net.get_node_name(handle)
                values = net.get_node_value(handle)
                true_prob = values[1] if values and len(values) > 1 else 0.0
                all_node_probs[name] = true_prob
                handle = net.get_next_node(handle)
        
        # Convert all node probabilities to fuzzy memberships using FBN
        fuzzy_interpretations = fbn.get_fuzzy_interpretation(all_node_probs)
        
        # Update Prometheus metrics for each node
        for node_name, memberships in fuzzy_interpretations.items():
            if memberships:  # Skip empty memberships
                FUZZY_MEMBERSHIP_LOW.labels(node_name=node_name).set(memberships.get('low', 0.0))
                FUZZY_MEMBERSHIP_MEDIUM.labels(node_name=node_name).set(memberships.get('medium', 0.0))
                FUZZY_MEMBERSHIP_HIGH.labels(node_name=node_name).set(memberships.get('high', 0.0))
        
        log_info(f"Updated fuzzy memberships for {len(fuzzy_interpretations)} nodes")
        
    except Exception as e:
        log_error("Error updating node fuzzy metrics", e)

for apt, net in nets.items():
    net.clear_all_evidence()
    net.update_beliefs()

    handle = net.get_first_node()
    while handle >= 0:
        name = net.get_node_name(handle)
        values = net.get_node_value(handle)
        true_prob = values[1] if values and len(values) > 1 else 0.0

        try:
            gauge = get_node_gauge(name)
            gauge.set(true_prob)
        except Exception as e:
            print(f"[WARN] Could not initialize gauge for node {name} in {apt}: {e}")

        handle = net.get_next_node(handle)

    root_node = apt_nodes.get(apt)
    if root_node:
        try:
            belief = net.get_node_value(root_node)[1]
            apt_gauges[apt].set(belief)
        except pysmile.SMILEException as e:
            print(f"[WARN] Could not initialize root node gauge for {apt}: {e}")
            apt_gauges[apt].set(0.0)

# Initialize fuzzy metrics for all nodes
update_all_node_fuzzy_metrics()

print("[INFO] Initial metrics populated with fuzzy memberships.")

# -----------------------------
# INFERENCE LOGGING
# -----------------------------

LOG_DIR = "logs"
LOG_FILE = os.path.join(LOG_DIR, "inference_log.json")

# Make sure logs folder exists
os.makedirs(LOG_DIR, exist_ok=True)

# In-memory log list
inference_log = []

def save_log_to_disk():
    try:
        with open(LOG_FILE, "w") as f:
            json.dump(inference_log, f, indent=2)
        print(f"[INFO] Inference log saved to {LOG_FILE}")
    except Exception as e:
        print(f"[ERROR] Could not save log: {e}")

def capture_snapshot():
    """
    Captures belief states for all BNs and appends to the log.
    """
    snapshot = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "beliefs": {}
    }

    for apt, net in nets.items():
        node_beliefs = {}
        handle = net.get_first_node()
        while handle >= 0:
            name = net.get_node_name(handle)
            values = net.get_node_value(handle)
            true_prob = values[1] if values and len(values) > 1 else 0.0
            node_beliefs[name] = true_prob
            handle = net.get_next_node(handle)
        snapshot["beliefs"][apt] = node_beliefs

    inference_log.append(snapshot)
    save_log_to_disk()

# -----------------------------
# API ROUTES
# -----------------------------

@app.route("/nodes", methods=["GET"])
def list_nodes():
    all_nodes = {}
    for apt, net in nets.items():
        node_names = []
        handle = net.get_first_node()
        while handle >= 0:
            name = net.get_node_name(handle)
            node_names.append(name)
            handle = net.get_next_node(handle)
        all_nodes[apt] = node_names
    return jsonify(all_nodes)


@app.route("/evidence", methods=["POST"])
@EVIDENCE_REQUEST_DURATION.time()
def update_evidence():
    EVIDENCE_REQUESTS_TOTAL.inc()

    data = request.get_json()
    evidence_list = data.get("evidence", [])

    results = {}

    for apt, net in nets.items():
        net.clear_all_evidence()

        nodes_in_bn = set()
        handle = net.get_first_node()
        while handle >= 0:
            name = net.get_node_name(handle)
            nodes_in_bn.add(name)
            handle = net.get_next_node(handle)

        for ev in evidence_list:
            if ev in nodes_in_bn:
                try:
                    net.set_evidence(ev, "True")
                except pysmile.SMILEException as e:
                    print(f"[WARN] Could not set evidence {ev} in {apt}: {e}")

        net.update_beliefs()

        node_beliefs = {}
        handle = net.get_first_node()
        while handle >= 0:
            name = net.get_node_name(handle)
            values = net.get_node_value(handle)
            node_beliefs[name] = values

            try:
                true_prob = values[1] if values and len(values) > 1 else 0.0
                gauge = get_node_gauge(name)
                gauge.set(true_prob)
            except Exception as e:
                print(f"[WARN] Could not set gauge for node {name} in {apt}: {e}")

            handle = net.get_next_node(handle)

        results[apt] = node_beliefs

        root_node = apt_nodes.get(apt)
        if root_node:
            try:
                belief = net.get_node_value(root_node)[1]
                apt_gauges[apt].set(belief)
            except pysmile.SMILEException as e:
                print(f"[WARN] Could not read belief for {apt}: {e}")
                apt_gauges[apt].set(0.0)

    # Update fuzzy memberships for all nodes after evidence processing
    update_all_node_fuzzy_metrics()
    
    # Capture log snapshot after updating all nets
    capture_snapshot()

    return jsonify(results)


@app.route("/inference", methods=["GET"])
def inference():
    results = {}
    for apt, net in nets.items():
        node_beliefs = {}
        handle = net.get_first_node()
        while handle >= 0:
            name = net.get_node_name(handle)
            values = net.get_node_value(handle)
            node_beliefs[name] = values
            handle = net.get_next_node(handle)
        results[apt] = node_beliefs
    return jsonify(results)


@app.route("/log", methods=["GET"])
def get_log():
    """
    Returns the full inference log.
    """
    return jsonify(inference_log)


@app.route("/report", methods=["POST"])
def submit_linguistic_report():
    """
    Submit linguistic evidence for fuzzy processing (Final Exam endpoint).
    
    Expected JSON format:
    {
        "evidence": {
            "processDelay": "moderate",
            "malware": "likely",
            "T1059.001": "high"
        }
    }
    """
    try:
        # Track linguistic evidence requests
        LINGUISTIC_EVIDENCE_REQUESTS_TOTAL.inc()
        
        data = request.get_json()
        if not data or "evidence" not in data:
            return jsonify({"error": "Missing 'evidence' field in request"}), 400
        
        linguistic_evidence = data["evidence"]
        
        # Track linguistic terms processed
        for node_name, linguistic_term in linguistic_evidence.items():
            LINGUISTIC_TERMS_PROCESSED.labels(node_name=node_name, linguistic_term=linguistic_term).inc()
        
        # Validate linguistic evidence
        is_valid, errors = validate_linguistic_evidence(linguistic_evidence)
        if not is_valid:
            return jsonify({"error": "Invalid linguistic evidence", "details": errors}), 400
        
        log_info(f"Received linguistic evidence: {linguistic_evidence}")
        
        # Process through FBN
        crisp_evidence = fbn.process_linguistic_evidence(linguistic_evidence)
        
        # Track crisp evidence values
        for node_name, crisp_value in crisp_evidence.items():
            CRISP_EVIDENCE_VALUE.labels(node_name=node_name).set(crisp_value)
        
        # Convert to evidence list format for existing BN processing
        evidence_list = []
        for node_name, crisp_value in crisp_evidence.items():
            # Set evidence if crisp value is above threshold (0.5)
            if crisp_value > 0.5:
                evidence_list.append(node_name)
        
        # Process through existing BN infrastructure
        results = {}
        fuzzy_results = {}
        
        for apt, net in nets.items():
            net.clear_all_evidence()
            
            nodes_in_bn = set()
            handle = net.get_first_node()
            while handle >= 0:
                name = net.get_node_name(handle)
                nodes_in_bn.add(name)
                handle = net.get_next_node(handle)
            
            # Set evidence based on crisp values
            for node_name, crisp_value in crisp_evidence.items():
                if node_name in nodes_in_bn:
                    try:
                        # Set evidence with probability-based approach
                        if crisp_value > 0.5:
                            net.set_evidence(node_name, "True")
                    except pysmile.SMILEException as e:
                        log_error(f"Could not set evidence {node_name} in {apt}", e)
            
            net.update_beliefs()
            
            # Collect results
            node_beliefs = {}
            handle = net.get_first_node()
            while handle >= 0:
                name = net.get_node_name(handle)
                values = net.get_node_value(handle)
                node_beliefs[name] = values
                
                # Update Prometheus metrics
                try:
                    true_prob = values[1] if values and len(values) > 1 else 0.0
                    gauge = get_node_gauge(name)
                    gauge.set(true_prob)
                except Exception as e:
                    log_error(f"Could not set gauge for node {name} in {apt}", e)
                
                handle = net.get_next_node(handle)
            
            results[apt] = node_beliefs
            
            # Update APT-level metrics
            root_node = apt_nodes.get(apt)
            if root_node:
                try:
                    belief = net.get_node_value(root_node)[1]
                    apt_gauges[apt].set(belief)
                except pysmile.SMILEException as e:
                    log_error(f"Could not read belief for {apt}", e)
                    apt_gauges[apt].set(0.0)
        
        # Generate fuzzy interpretations for human-readable output
        crisp_results = {}
        for apt, node_beliefs in results.items():
            for node_name, values in node_beliefs.items():
                if len(values) > 1:
                    crisp_results[node_name] = values[1]  # TRUE probability
        
        fuzzy_interpretations = fbn.get_fuzzy_interpretation(crisp_results)
        linguistic_summary = fbn.get_linguistic_summary(fuzzy_interpretations)
        
        # Update conversion accuracy metric
        if crisp_evidence:
            accuracy = sum(crisp_evidence.values()) / len(crisp_evidence)
            FUZZY_CONVERSION_ACCURACY.set(accuracy)
        
        # Update APT-specific fuzzy metrics for dashboard (using APT Occurred node probabilities)
        update_apt_fuzzy_metrics(linguistic_evidence, results)
        
        # Update fuzzy memberships for all nodes after evidence processing
        update_all_node_fuzzy_metrics()
        
        # Capture log snapshot
        capture_snapshot()
        
        response = {
            "status": "success",
            "linguistic_input": linguistic_evidence,
            "crisp_evidence": crisp_evidence,
            "bn_results": results,
            "fuzzy_interpretation": fuzzy_interpretations,
            "linguistic_summary": linguistic_summary
        }
        
        log_info(f"Successfully processed linguistic report for {len(results)} APTs")
        return jsonify(response)
        
    except Exception as e:
        log_error("Error processing linguistic report", e)
        return jsonify({"error": "Internal server error", "details": str(e)}), 500


@app.route("/fuzzy-evidence", methods=["POST"])
def submit_fuzzy_evidence():
    """
    Submit fuzzy evidence directly (Final Exam endpoint).
    
    Expected JSON format:
    {
        "evidence": {
            "T1059.001": {"low": 0.1, "medium": 0.2, "high": 0.7},
            "processDelay": {"low": 0.0, "medium": 1.0, "high": 0.0}
        }
    }
    """
    try:
        # Track fuzzy evidence requests
        FUZZY_EVIDENCE_REQUESTS_TOTAL.inc()
        
        data = request.get_json()
        if not data or "evidence" not in data:
            return jsonify({"error": "Missing 'evidence' field in request"}), 400
        
        fuzzy_evidence = data["evidence"]
        
        # Track fuzzy membership degrees
        for node_name, fuzzy_values in fuzzy_evidence.items():
            if isinstance(fuzzy_values, dict):
                FUZZY_MEMBERSHIP_LOW.labels(node_name=node_name).set(fuzzy_values.get("low", 0.0))
                FUZZY_MEMBERSHIP_MEDIUM.labels(node_name=node_name).set(fuzzy_values.get("medium", 0.0))
                FUZZY_MEMBERSHIP_HIGH.labels(node_name=node_name).set(fuzzy_values.get("high", 0.0))
        
        # Validate fuzzy evidence format
        for node_name, fuzzy_values in fuzzy_evidence.items():
            if not isinstance(fuzzy_values, dict):
                return jsonify({"error": f"Fuzzy values for '{node_name}' must be a dictionary"}), 400
            
            # Check for required fuzzy terms
            required_terms = {"low", "medium", "high"}
            if not required_terms.issubset(fuzzy_values.keys()):
                return jsonify({"error": f"Missing fuzzy terms for '{node_name}'. Required: {required_terms}"}), 400
        
        log_info(f"Received fuzzy evidence: {fuzzy_evidence}")
        
        # Convert fuzzy evidence to crisp
        crisp_evidence = fbn.fuzzy_to_crisp(fuzzy_evidence)
        
        # Track crisp evidence values
        for node_name, crisp_value in crisp_evidence.items():
            CRISP_EVIDENCE_VALUE.labels(node_name=node_name).set(crisp_value)
        
        # Process through existing BN infrastructure (similar to /report)
        results = {}
        
        for apt, net in nets.items():
            net.clear_all_evidence()
            
            nodes_in_bn = set()
            handle = net.get_first_node()
            while handle >= 0:
                name = net.get_node_name(handle)
                nodes_in_bn.add(name)
                handle = net.get_next_node(handle)
            
            # Set evidence based on crisp values
            for node_name, crisp_value in crisp_evidence.items():
                if node_name in nodes_in_bn:
                    try:
                        if crisp_value > 0.5:
                            net.set_evidence(node_name, "True")
                    except pysmile.SMILEException as e:
                        log_error(f"Could not set evidence {node_name} in {apt}", e)
            
            net.update_beliefs()
            
            # Collect results
            node_beliefs = {}
            handle = net.get_first_node()
            while handle >= 0:
                name = net.get_node_name(handle)
                values = net.get_node_value(handle)
                node_beliefs[name] = values
                
                # Update metrics
                try:
                    true_prob = values[1] if values and len(values) > 1 else 0.0
                    gauge = get_node_gauge(name)
                    gauge.set(true_prob)
                except Exception as e:
                    log_error(f"Could not set gauge for node {name} in {apt}", e)
                
                handle = net.get_next_node(handle)
            
            results[apt] = node_beliefs
            
            # Update APT metrics
            root_node = apt_nodes.get(apt)
            if root_node:
                try:
                    belief = net.get_node_value(root_node)[1]
                    apt_gauges[apt].set(belief)
                except pysmile.SMILEException as e:
                    log_error(f"Could not read belief for {apt}", e)
                    apt_gauges[apt].set(0.0)
        
        # Generate linguistic summary
        crisp_results = {}
        for apt, node_beliefs in results.items():
            for node_name, values in node_beliefs.items():
                if len(values) > 1:
                    crisp_results[node_name] = values[1]
        
        fuzzy_interpretations = fbn.get_fuzzy_interpretation(crisp_results)
        linguistic_summary = fbn.get_linguistic_summary(fuzzy_interpretations)
        
        # Update conversion accuracy metric
        if crisp_evidence:
            accuracy = sum(crisp_evidence.values()) / len(crisp_evidence)
            FUZZY_CONVERSION_ACCURACY.set(accuracy)
        
        # Track ANFIS learning iterations (simulated)
        ANFIS_LEARNING_ITERATIONS.inc()
        
        # Update APT-specific fuzzy metrics for dashboard
        update_apt_fuzzy_metrics(fuzzy_evidence, results)
        
        # Update fuzzy memberships for all nodes after evidence processing
        update_all_node_fuzzy_metrics()
        
        # Capture log snapshot
        capture_snapshot()
        
        response = {
            "status": "success",
            "fuzzy_input": fuzzy_evidence,
            "crisp_evidence": crisp_evidence,
            "bn_results": results,
            "fuzzy_interpretation": fuzzy_interpretations,
            "linguistic_summary": linguistic_summary
        }
        
        log_info(f"Successfully processed fuzzy evidence for {len(results)} APTs")
        return jsonify(response)
        
    except Exception as e:
        log_error("Error processing fuzzy evidence", e)
        return jsonify({"error": "Internal server error", "details": str(e)}), 500


@app.route("/metrics", methods=["GET"])
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
