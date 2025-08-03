#!/usr/bin/env python3
"""
Bayesian Network Generator for MITRE ATT&CK Attack Flows

This script converts STIX-formatted attack flow JSON files into XDSL Bayesian Network files
with dynamic model selection based on node characteristics. Supports multiple BN models:
- Naive Bayes: Direct cause-effect relationships (single parent)
- Noisy-OR: Independent triggering (any parent can cause effect)
- Noisy-MAX: Progressive multi-state impact (multiple parents, many children)
- Noisy-Adder: Cumulative effects (multiple parents, aggregation)

Author: CYSE 630 Midterm Project
Date: 2025
"""

import os
import json
import pysmile
import pysmile_license
import re
import itertools
import yaml
import logging
from datetime import datetime

# Create a logger
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Create a file handler and a stream handler
os.makedirs('logs', exist_ok=True)
file_handler = logging.FileHandler('logs/bn_generator.log')
stream_handler = logging.StreamHandler()

# Create a formatter and add it to the handlers
formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
file_handler.setFormatter(formatter)
stream_handler.setFormatter(formatter)

# Add the handlers to the logger
logger.addHandler(file_handler)
logger.addHandler(stream_handler)

# -----------------------------
# CONSTANTS
# -----------------------------

# Node type constants for model selection
MIN_CHILDREN_FOR_NOISY_MAX = 3
SINGLE_PARENT_THRESHOLD = 1
MULTI_PARENT_THRESHOLD = 1

# STIX object types to include in BN
ALLOWED_STIX_TYPES = {
    "attack-action",
    "attack-condition", 
    "attack-operator"
}

# -----------------------------
# CONFIG LOAD
# -----------------------------

CONFIG_FILE = "config.yaml"

with open(CONFIG_FILE, "r") as f:
    config = yaml.safe_load(f)

INPUT_DIR = "inputs"
OUTPUT_DIR = "xdsl_files"
DEFAULT_PRIOR = config["default_prior"]
TRUE_PROB = config["influence_true_prob"]
FALSE_PROB = config["influence_false_prob"]

# Dynamic model selection parameters
DYNAMIC_MODEL_SELECTION = config.get("dynamic_model_selection", True)
FALLBACK_MODEL = config.get("fallback_model", "noisy_or")
NOISY_MAX_STATES = config.get("noisy_max_states", ["False", "True"])
NOISY_ADDER_WEIGHT = config.get("noisy_adder_weights", 1.0)

# Model-specific probability parameters
NAIVE_BAYES_TRUE_PROB = config.get("naive_bayes_true_prob", TRUE_PROB)
NAIVE_BAYES_FALSE_PROB = config.get("naive_bayes_false_prob", FALSE_PROB)
NOISY_OR_TRUE_PROB = config.get("noisy_or_true_prob", TRUE_PROB)
NOISY_OR_FALSE_PROB = config.get("noisy_or_false_prob", FALSE_PROB)
NOISY_MAX_TRUE_PROB = config.get("noisy_max_true_prob", TRUE_PROB)
NOISY_MAX_FALSE_PROB = config.get("noisy_max_false_prob", FALSE_PROB)
NOISY_ADDER_TRUE_PROB = config.get("noisy_adder_true_prob", TRUE_PROB)
NOISY_ADDER_FALSE_PROB = config.get("noisy_adder_false_prob", FALSE_PROB)

# Legacy support for old config format
MODEL = config.get("model", FALLBACK_MODEL)  # Backward compatibility

os.makedirs(OUTPUT_DIR, exist_ok=True)

# -----------------------------
# HELPERS
# -----------------------------

def sanitize_name(name):
    name = name.replace(" ", "_")
    name = name.replace("-", "_")
    name = name.replace("(", "_").replace(")", "_")
    name = re.sub(r"[^A-Za-z0-9_]", "", name)
    name = re.sub(r"_+", "_", name)
    name = name.strip("_")
    if not name or not name[0].isalpha():
        name = "N_" + name
    return name

def build_noisy_or_cpt(num_parents, true_prob, false_prob):
    combinations = list(itertools.product(["False", "True"], repeat=num_parents))
    definition = []
    for combo in combinations:
        if "True" in combo:
            definition.extend([1 - true_prob, true_prob])
        else:
            definition.extend([1 - false_prob, false_prob])
    return definition

def build_naive_bayes_cpt(num_parents, true_prob, false_prob):
    # Handle root nodes (0 parents) - use base probability
    if num_parents == 0:
        prob = false_prob  # Use false_prob as base probability for root nodes
        return [1 - prob, prob]
    
    combinations = list(itertools.product(["False", "True"], repeat=num_parents))
    definition = []
    for combo in combinations:
        true_count = combo.count("True")
        prob = false_prob + (true_prob - false_prob) * (true_count / num_parents)
        definition.extend([1 - prob, prob])
    return definition

def build_noisy_max_cpt(num_parents, true_prob, false_prob, states=["False", "True"]):
    """
    Build Noisy-MAX CPT for multiple ordered states.
    For binary case, falls back to Noisy-OR behavior.
    """
    if len(states) == 2:  # Binary case - use Noisy-OR
        return build_noisy_or_cpt(num_parents, true_prob, false_prob)
    
    # Multi-state Noisy-MAX implementation
    combinations = list(itertools.product(["False", "True"], repeat=num_parents))
    definition = []
    
    for combo in combinations:
        if "True" not in combo:
            # No parents active - low probability for higher states
            probs = [1 - false_prob] + [false_prob / (len(states) - 1)] * (len(states) - 1)
        else:
            # At least one parent active - higher probability for higher states
            active_count = combo.count("True")
            max_level = min(active_count, len(states) - 1)
            
            # Distribute probability based on maximum achievable level
            probs = [0.0] * len(states)
            probs[max_level] = true_prob
            remaining_prob = 1 - true_prob
            
            # Distribute remaining probability among lower states
            for i in range(max_level):
                probs[i] = remaining_prob / max_level if max_level > 0 else 0
        
        definition.extend(probs)
    
    return definition

def build_noisy_adder_cpt(num_parents, true_prob, false_prob, weight=1.0):
    """
    Build Noisy-Adder CPT where parent influences are additive.
    Each parent contributes a weighted score that gets summed.
    """
    combinations = list(itertools.product(["False", "True"], repeat=num_parents))
    definition = []
    
    for combo in combinations:
        # Calculate additive score from active parents
        active_count = combo.count("True")
        additive_score = active_count * weight
        
        # Convert additive score to probability using sigmoid-like function
        if active_count == 0:
            prob = false_prob
        else:
            # Linear interpolation based on proportion of active parents
            max_score = num_parents * weight
            normalized_score = additive_score / max_score if max_score > 0 else 0
            prob = false_prob + (true_prob - false_prob) * normalized_score
        
        # Ensure probability is within bounds
        prob = max(0.0, min(1.0, prob))
        definition.extend([1 - prob, prob])
    
    return definition

def select_model_for_node(node_name, parents, children, node_type=None, objects_dict=None):
    """
    Dynamically select the appropriate BN model based on node characteristics.
    
    Args:
        node_name (str): Name of the node
        parents (list): List of parent node names
        children (list): List of child node names
        node_type (str, optional): Type hint for the node
        objects_dict (dict, optional): STIX objects dictionary for additional context
    
    Returns:
        str: Selected model name ('naive_bayes', 'noisy_or', 'noisy_max', 'noisy_adder')
    
    Rules based on professor's lectures:
    - Naive Bayes: Node has exactly 1 parent (direct cause-effect)
    - Noisy-OR: Node has multiple parents, independent triggers
    - Noisy-MAX: Node has multiple parents with many children (progressive impact)
    - Noisy-Adder: Node has multiple parents, leaf node or aggregator
    """
    num_parents = len(parents)
    num_children = len(children)
    
    logger.info(f"[MODEL_SELECTION] Node: {node_name}")
    logger.info(f"[MODEL_SELECTION]   Parents: {num_parents}, Children: {num_children}")
    
    # Root node (no parents) - use base probability model
    if num_parents == 0:
        model = "naive_bayes"
        logger.info(f"[MODEL_SELECTION]   Selected: {model} (root node - base probability)")
        return model
    
    # Single parent - direct cause-effect relationship
    elif num_parents == SINGLE_PARENT_THRESHOLD:
        model = "naive_bayes"
        logger.info(f"[MODEL_SELECTION]   Selected: {model} (single parent - direct cause-effect)")
        return model
    
    # Multiple parents - choose based on children count
    elif num_parents > MULTI_PARENT_THRESHOLD:
        if num_children == 0:
            # Leaf node - use additive model for aggregation
            model = "noisy_adder"
            logger.info(f"[MODEL_SELECTION]   Selected: {model} (multi-parent leaf - additive effects)")
            return model
        elif num_children >= MIN_CHILDREN_FOR_NOISY_MAX:
            # Many children - progressive impact model
            model = "noisy_max"
            logger.info(f"[MODEL_SELECTION]   Selected: {model} (multi-parent, many children - progressive impact)")
            return model
        else:
            # Few children - independent triggers
            model = "noisy_or"
            logger.info(f"[MODEL_SELECTION]   Selected: {model} (multi-parent - independent triggers)")
            return model
    
    # Fallback case
    else:
        model = "noisy_or"
        logger.info(f"[MODEL_SELECTION]   Selected: {model} (fallback)")
        return model

def build_cpt_for_model(model, num_parents, true_prob, false_prob, **kwargs):
    """
    Build CPT based on the selected model type using model-specific probabilities.
    """
    if model == "naive_bayes":
        return build_naive_bayes_cpt(num_parents, NAIVE_BAYES_TRUE_PROB, NAIVE_BAYES_FALSE_PROB)
    elif model == "noisy_or":
        return build_noisy_or_cpt(num_parents, NOISY_OR_TRUE_PROB, NOISY_OR_FALSE_PROB)
    elif model == "noisy_max":
        states = kwargs.get("states", ["False", "True"])
        return build_noisy_max_cpt(num_parents, NOISY_MAX_TRUE_PROB, NOISY_MAX_FALSE_PROB, states)
    elif model == "noisy_adder":
        weight = kwargs.get("weight", 1.0)
        return build_noisy_adder_cpt(num_parents, NOISY_ADDER_TRUE_PROB, NOISY_ADDER_FALSE_PROB, weight)
    else:
        # Default fallback to Noisy-OR with its specific probabilities
        return build_noisy_or_cpt(num_parents, NOISY_OR_TRUE_PROB, NOISY_OR_FALSE_PROB)

def traverse_attack_flow(start_id, objects_dict, visited, nodes, edges, allowed_types):
    if start_id in visited:
        return

    visited.add(start_id)
    obj = objects_dict.get(start_id)
    if obj is None:
        return

    if obj["type"] in allowed_types:
        obj_name = obj.get("name", obj["id"])
        clean_name = sanitize_name(obj_name)[:30]
        type_name = sanitize_name(obj["type"])
        stix_id = obj["id"].split("--")[-1][:8] if "--" in obj["id"] else obj["id"][:8]
        node_name = f"{clean_name}_{type_name}_{stix_id}"

        nodes[start_id] = node_name

        if obj["type"] == "attack-action":
            for child_id in obj.get("effect_refs", []):
                edges.append((start_id, child_id))
                traverse_attack_flow(child_id, objects_dict, visited, nodes, edges, allowed_types)

def process_json_file(filepath, output_path, apt_name):
    apt_root_node = f"{apt_name}Occurred"

    with open(filepath, "r", encoding="utf-8") as f:
        data = json.load(f)

    objects_dict = {}
    for obj in data.get("objects", []):
        if "id" in obj:
            objects_dict[obj["id"]] = obj

    allowed_types = [
        "attack-action",
        "attack-condition",
        "attack-operator",
        "attack-object"
    ]

    attack_flows = [
        obj for obj in data.get("objects", [])
        if obj.get("type") == "attack-flow"
    ]

    if not attack_flows:
        logger.warning(f"No attack-flow found in {os.path.basename(filepath)}")
        return

    nodes = {}
    edges = []
    visited = set()
    start_nodes = set()

    for flow in attack_flows:
        for start_id in flow.get("start_refs", []):
            traverse_attack_flow(start_id, objects_dict, visited, nodes, edges, allowed_types)
            start_nodes.add(start_id)

    if not nodes:
        logger.warning(f"No relevant nodes found in {os.path.basename(filepath)}")
        return

    net = pysmile.Network()

    # Create APT-level root node
    apt_handle = net.add_node(pysmile.NodeType.CPT, apt_root_node)
    net.set_node_name(apt_handle, apt_root_node)
    net.set_outcome_id(apt_root_node, 0, "False")
    net.set_outcome_id(apt_root_node, 1, "True")
    net.set_node_definition(apt_root_node, DEFAULT_PRIOR)

    node_handles = {}

    for stix_id, node_name in nodes.items():
        if node_name not in node_handles:
            handle = net.add_node(pysmile.NodeType.CPT, node_name)
            net.set_node_name(handle, node_name)
            net.set_outcome_id(node_name, 0, "False")
            net.set_outcome_id(node_name, 1, "True")
            net.set_node_definition(node_name, DEFAULT_PRIOR)
            node_handles[node_name] = handle

    for start_id in start_nodes:
        child_name = nodes.get(start_id)
        if not child_name:
            continue
        try:
            net.add_arc(apt_root_node, child_name)
        except pysmile.SMILEException as e:
            print(f"[WARN] Could not add arc from APT root to {child_name}: {e}")

    for parent_id, child_id in edges:
        parent_name = nodes.get(parent_id)
        child_name = nodes.get(child_id)

        if not parent_name or not child_name:
            print(f"[SKIP] Arc skipped because node missing: {parent_id} → {child_id}")
            continue

        if parent_name == child_name:
            print(f"[SKIP] Skipped self-loop arc for {parent_name}")
            continue

        try:
            net.add_arc(parent_name, child_name)
        except pysmile.SMILEException as e:
            print(f"[WARN] Could not add arc from {parent_name} to {child_name}: {e}")

    # Dynamic Model Selection and CPT Assignment
    logger.info(f"Using dynamic model selection: {DYNAMIC_MODEL_SELECTION}")
    
    # Build network structure analysis for model selection
    network_structure = {}
    all_node_names = [apt_root_node] + list(node_handles.keys())
    
    for node_name in all_node_names:
        parents = net.get_parents(node_name)
        children = net.get_children(node_name)
        network_structure[node_name] = {
            'parents': parents,
            'children': children
        }
    
    # Update APT root node CPT
    parents_of_occurred = net.get_parents(apt_root_node)
    num_parents = len(parents_of_occurred)
    
    # Always use dynamic model selection for root node
    if DYNAMIC_MODEL_SELECTION:
        children_of_occurred = net.get_children(apt_root_node)
        selected_model = select_model_for_node(
            apt_root_node, 
            parents_of_occurred, 
            children_of_occurred,
            node_type="root",
            objects_dict=objects_dict
        )
        definition = build_cpt_for_model(
            selected_model, 
            num_parents, 
            TRUE_PROB, 
            FALSE_PROB,
            states=NOISY_MAX_STATES,
            weight=NOISY_ADDER_WEIGHT
        )
    else:
        # Use fallback model
        definition = build_cpt_for_model(
            FALLBACK_MODEL, 
            num_parents, 
            TRUE_PROB, 
            FALSE_PROB
        )
    
    net.set_node_definition(apt_root_node, definition)
    if num_parents > 0:
        print(f"[INFO] Updated CPT for {apt_root_node} with {num_parents} parent(s).")
    else:
        print(f"[INFO] Updated CPT for {apt_root_node} as root node (0 parents).")

    # Update all other nodes with dynamic model selection
    all_nodes = list(node_handles.keys())
    for node_name in all_nodes:
        parents = net.get_parents(node_name)
        if not parents:
            continue
            
        num_parents = len(parents)
        
        if DYNAMIC_MODEL_SELECTION:
            children = net.get_children(node_name)
            selected_model = select_model_for_node(
                node_name, 
                parents, 
                children,
                objects_dict=objects_dict
            )
            definition = build_cpt_for_model(
                selected_model, 
                num_parents, 
                TRUE_PROB, 
                FALSE_PROB,
                states=NOISY_MAX_STATES,
                weight=NOISY_ADDER_WEIGHT
            )
        else:
            # Use fallback model
            definition = build_cpt_for_model(
                FALLBACK_MODEL, 
                num_parents, 
                TRUE_PROB, 
                FALSE_PROB
            )
        
        net.set_node_definition(node_name, definition)

    net.write_file(output_path)
    logger.info(f"Successfully saved BN to {output_path}")

def main():
    json_files = [
        f for f in os.listdir(INPUT_DIR)
        if f.endswith(".json")
    ]

    if not json_files:
        logger.warning("No JSON files found in inputs directory")
        return

    for json_file in json_files:
        apt_name = json_file.replace(".json", "")
        clean_apt_name = sanitize_name(apt_name)
        json_path = os.path.join(INPUT_DIR, json_file)
        xdsl_path = os.path.join(OUTPUT_DIR, f"{clean_apt_name}.xdsl")

        if os.path.exists(xdsl_path):
            logger.info(f"Overwriting existing {xdsl_path}")

        try:
            process_json_file(json_path, xdsl_path, clean_apt_name)
        except Exception as e:
            logger.error(f"Failed to process {json_file}: {str(e)}")

if __name__ == "__main__":
    main()
