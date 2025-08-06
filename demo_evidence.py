#!/usr/bin/env python3
"""
Demo Evidence Submission Script
CYSE 630 Final Exam Project - Fuzzy Bayesian Network System

This script demonstrates the Fuzzy Bayesian Network system by submitting
multiple layers of evidence for different APTs and attack scenarios.
It showcases fuzzy logic integration, real-time metric updates, and
dashboard visualization capabilities.

Usage:
    python demo_evidence.py [--scenario SCENARIO_NAME]
    
Available scenarios:
    - basic: Simple evidence submission for 3 APTs
    - advanced: Complex multi-layer evidence for 5 APTs  
    - comprehensive: Full demonstration across 10 APTs
"""

import requests
import json
import time
import sys
import argparse
from datetime import datetime

# MITRE ATT&CK Technique Mapping for Educational Purposes
MITRE_TECHNIQUES = {
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link", 
    "T1059.001": "PowerShell",
    "T1055": "Process Injection",
    "T1083": "File and Directory Discovery",
    "T1027": "Obfuscated Files or Information",
    "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery",
    "T1082": "System Information Discovery",
    "T1204.002": "Malicious File",
    "T1105": "Ingress Tool Transfer",
    "T1078": "Valid Accounts",
    "T1021.001": "Remote Desktop Protocol",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1057": "Process Discovery"
}

# Configuration
FLASK_URL = "http://localhost:8000"
GRAFANA_URL = "http://localhost:3000"

# Demo Evidence Scenarios - Using Actual System Node Names
DEMO_SCENARIOS = {
    "basic": {
        "description": "Basic demonstration with 3 APTs showing different risk levels",
        "evidence": [
            {
                "apt": "OceanLotus",
                "evidence": {
                    "Spearphishing_Attachment_attack_action_8196f7e1": "high"
                },
                "description": "High-confidence spearphishing attachment detection",
                "mitre_mapping": {
                    "Spearphishing_Attachment_attack_action_8196f7e1": "T1566.001 - Spearphishing Attachment"
                }
            },
            {
                "apt": "BlackBastaRansomware", 
                "evidence": {
                    "Data_Encrypted_for_Impact_attack_action_5e4665b8": "high",
                    "Inhibit_System_Recovery_attack_action_c6b13c90": "high"
                },
                "description": "Active ransomware deployment with data encryption and recovery inhibition",
                "mitre_mapping": {
                    "Data_Encrypted_for_Impact_attack_action_5e4665b8": "T1486 - Data Encrypted for Impact",
                    "Inhibit_System_Recovery_attack_action_c6b13c90": "T1490 - Inhibit System Recovery"
                }
            },
            {
                "apt": "ToolShellVulnerabilityinSharepoint",
                "evidence": {
                    "PowerShell_attack_action_d2509fcf": "moderate",
                    "Web_Shell_attack_action_6f4c597c": "high"
                },
                "description": "SharePoint exploitation with PowerShell and web shell deployment",
                "mitre_mapping": {
                    "PowerShell_attack_action_d2509fcf": "T1059.001 - PowerShell",
                    "Web_Shell_attack_action_6f4c597c": "T1505.003 - Web Shell"
                }
            }
        ]
    },
    
    "advanced": {
        "description": "Advanced demonstration with 5 APTs showing complex attack patterns",
        "evidence": [
            {
                "apt": "OceanLotus",
                "evidence": {
                    "Spearphishing_Attachment_attack_action_8196f7e1": "high"
                },
                "description": "Sophisticated spearphishing attack with high confidence indicators",
                "mitre_mapping": {
                    "Spearphishing_Attachment_attack_action_8196f7e1": "T1566.001 - Spearphishing Attachment"
                }
            },
            {
                "apt": "ToolShellVulnerabilityinSharepoint",
                "evidence": {
                    "PowerShell_attack_action_d2509fcf": "high",
                    "Web_Shell_attack_action_6f4c597c": "high"
                },
                "description": "Active SharePoint exploitation with PowerShell and web shell deployment",
                "mitre_mapping": {
                    "PowerShell_attack_action_d2509fcf": "T1059.001 - PowerShell",
                    "Web_Shell_attack_action_6f4c597c": "T1505.003 - Web Shell"
                }
            },
            {
                "apt": "SearchAwesomeAdware",
                "evidence": {
                    "Ingress_Tool_Transfer_attack_action_91742a64": "high",
                    "Ingress_Tool_Transfer_attack_action_ef2455bc": "moderate"
                },
                "description": "Malware distribution with tool transfer capabilities",
                "mitre_mapping": {
                    "Ingress_Tool_Transfer_attack_action_91742a64": "T1105 - Ingress Tool Transfer",
                    "Ingress_Tool_Transfer_attack_action_ef2455bc": "T1105 - Ingress Tool Transfer"
                }
            },
            {
                "apt": "SolarWinds",
                "evidence": {
                    "Code_Signing_attack_action_fce268a4": "high"
                },
                "description": "Supply chain compromise with code signing abuse",
                "mitre_mapping": {
                    "Code_Signing_attack_action_fce268a4": "T1553.002 - Code Signing"
                }
            },
            {
                "apt": "NotPetya",
                "evidence": {
                    "Compromise_Software_Supply_Cha_attack_action_9ac3cd71": "high",
                    "Compromise_Software_Supply_Cha_attack_action_460b67ee": "moderate"
                },
                "description": "Nation-state supply chain attack with widespread impact",
                "mitre_mapping": {
                    "Compromise_Software_Supply_Cha_attack_action_9ac3cd71": "T1195 - Supply Chain Compromise",
                    "Compromise_Software_Supply_Cha_attack_action_460b67ee": "T1195 - Supply Chain Compromise"
                }
            }
        ]
    },
    
    "comprehensive": {
        "description": "Comprehensive demonstration across 10 APTs with varied attack vectors",
        "evidence": [
            {
                "apt": "OceanLotus",
                "evidence": {
                    "Spearphishing_Attachment_attack_action_8196f7e1": "high"
                },
                "description": "Full-spectrum APT activity with multiple high-confidence indicators",
                "mitre_mapping": {
                    "Spearphishing_Attachment_attack_action_8196f7e1": "T1566.001 - Spearphishing Attachment"
                }
            },
            {
                "apt": "BlackBastaRansomware",
                "evidence": {
                    "Data_Encrypted_for_Impact_attack_action_5e4665b8": "high",
                    "Inhibit_System_Recovery_attack_action_c6b13c90": "high"
                },
                "description": "Active ransomware with comprehensive system reconnaissance",
                "mitre_mapping": {
                    "Data_Encrypted_for_Impact_attack_action_5e4665b8": "T1486 - Data Encrypted for Impact",
                    "Inhibit_System_Recovery_attack_action_c6b13c90": "T1490 - Inhibit System Recovery"
                }
            },
            {
                "apt": "SearchAwesomeAdware",
                "evidence": {
                    "Ingress_Tool_Transfer_attack_action_91742a64": "high",
                    "Ingress_Tool_Transfer_attack_action_ef2455bc": "moderate"
                },
                "description": "Nation-state actor with advanced evasion techniques",
                "mitre_mapping": {
                    "Ingress_Tool_Transfer_attack_action_91742a64": "T1105 - Ingress Tool Transfer",
                    "Ingress_Tool_Transfer_attack_action_ef2455bc": "T1105 - Ingress Tool Transfer"
                }
            },
            {
                "apt": "ToolShellVulnerabilityinSharepoint",
                "evidence": {
                    "PowerShell_attack_action_d2509fcf": "high",
                    "Web_Shell_attack_action_6f4c597c": "high"
                },
                "description": "SharePoint exploitation with persistence and lateral movement",
                "mitre_mapping": {
                    "PowerShell_attack_action_d2509fcf": "T1059.001 - PowerShell",
                    "Web_Shell_attack_action_6f4c597c": "T1505.003 - Web Shell"
                }
            },
            {
                "apt": "SolarWinds",
                "evidence": {
                    "Code_Signing_attack_action_fce268a4": "high"
                },
                "description": "Supply chain compromise with advanced techniques",
                "mitre_mapping": {
                    "Code_Signing_attack_action_fce268a4": "T1553.002 - Code Signing"
                }
            },
            {
                "apt": "NotPetya",
                "evidence": {
                    "Compromise_Software_Supply_Cha_attack_action_9ac3cd71": "high",
                    "Compromise_Software_Supply_Cha_attack_action_460b67ee": "moderate"
                },
                "description": "Nation-state supply chain attack with command execution and discovery",
                "mitre_mapping": {
                    "Compromise_Software_Supply_Cha_attack_action_9ac3cd71": "T1195 - Supply Chain Compromise",
                    "Compromise_Software_Supply_Cha_attack_action_460b67ee": "T1195 - Supply Chain Compromise"
                }
            },
            {
                "apt": "Shamoon",
                "evidence": {
                    "Ingress_Tool_Transfer_attack_action_45238a64": "high"
                },
                "description": "Banking trojan with email-based initial access",
                "mitre_mapping": {
                    "Ingress_Tool_Transfer_attack_action_45238a64": "T1105 - Ingress Tool Transfer"
                }
            },
            {
                "apt": "SonyMalware",
                "evidence": {
                    "Ingress_Tool_Transfer_attack_action_7db3befa": "high"
                },
                "description": "Modular banking trojan with reconnaissance capabilities",
                "mitre_mapping": {
                    "Ingress_Tool_Transfer_attack_action_7db3befa": "T1105 - Ingress Tool Transfer"
                }
            },
            {
                "apt": "TargetBreach",
                "evidence": {
                    "Client_Configurations_attack_action_9ac3cd71": "high"
                },
                "description": "Targeted ransomware with process discovery",
                "mitre_mapping": {
                    "Client_Configurations_attack_action_9ac3cd71": "T1592.004 - Client Configurations"
                }
            },
            {
                "apt": "UberBreach",
                "evidence": {
                    "Compromise_Accounts_attack_action_b1b20bb1": "high"
                },
                "description": "Ransomware-as-a-Service with comprehensive system mapping",
                "mitre_mapping": {
                    "Compromise_Accounts_attack_action_b1b20bb1": "T1586 - Compromise Accounts"
                }
            }
        ]
    }
}

def print_banner():
    """Print demo banner with system information"""
    print("=" * 80)
    print("FUZZY BAYESIAN NETWORK SYSTEM - EVIDENCE DEMONSTRATION")
    print("CYSE 630 Final Exam Project")
    print("=" * 80)
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Flask Service: {FLASK_URL}")
    print(f"Grafana Dashboard: {GRAFANA_URL}")
    print("=" * 80)

def check_service_health():
    """Check if Flask service is running and healthy"""
    try:
        response = requests.get(f"{FLASK_URL}/metrics", timeout=5)
        if response.status_code == 200:
            print("[SUCCESS] Flask service is healthy and ready")
            return True
        else:
            print(f"[ERROR] Flask service returned status {response.status_code}")
            return False
    except requests.exceptions.RequestException as e:
        print(f"[ERROR] Flask service is not accessible: {e}")
        return False

def submit_evidence(apt_name, evidence_data, description, mitre_mapping=None):
    """
    Submit evidence to the Flask web service with verbose educational output
    """
    print(f"\n--- Evidence Submission for {apt_name} ---")
    print(f"Scenario: {description}")
    
    # Get baseline metrics before submission (both APT-level and node-level)
    print(f"\n[BASELINE ASSESSMENT - {apt_name}]")
    before_apt_metrics = get_apt_metrics(apt_name)
    before_node_metrics = {}
    
    # Get baseline for each evidence node
    for node_name in evidence_data.keys():
        before_node_metrics[node_name] = get_node_metrics(node_name)
    
    if before_apt_metrics:
        print(f"APT-level fuzzy membership values:")
        for risk_level, value in before_apt_metrics.items():
            print(f"  {risk_level.upper()}: {value:.3f}")
    else:
        print(f"No existing APT-level metrics found (first-time assessment)")
        before_apt_metrics = {'low': 0.0, 'medium': 0.0, 'high': 0.0}
    
    print(f"\n[EVIDENCE ANALYSIS]")
    
    # Show detailed evidence breakdown
    for node_name, confidence in evidence_data.items():
        print(f"  • Node: {node_name}")
        print(f"    Confidence Level: {confidence.upper()}")
        
        # Show baseline for this specific node (what dashboard shows)
        if node_name in before_node_metrics and before_node_metrics[node_name]:
            node_baseline = before_node_metrics[node_name]
            print(f"    Current Node Values: Low={node_baseline.get('low', 0):.3f}, Med={node_baseline.get('medium', 0):.3f}, High={node_baseline.get('high', 0):.3f}")
        else:
            print(f"    Current Node Values: No baseline found")
            before_node_metrics[node_name] = {'low': 0.0, 'medium': 0.0, 'high': 0.0}
        
        # Explain what will happen to this evidence
        print(f"    Expected: '{confidence}' evidence will be converted to crisp value, then processed by Bayesian Network")
        
        # Show MITRE mapping if available
        if mitre_mapping and node_name in mitre_mapping:
            print(f"    MITRE ATT&CK: {mitre_mapping[node_name]}")
        
        # Explain confidence levels
        confidence_explanation = {
            "low": "Minimal indicators, possible false positive",
            "moderate": "Some indicators present, medium confidence", 
            "high": "Strong indicators, high confidence",
            "severe": "Critical indicators, immediate attention required"
        }
        print(f"    Meaning: {confidence_explanation.get(confidence.lower(), 'Unknown confidence level')}")
        print()
    
    print(f"[SUBMITTING TO FLASK API]")
    print(f"  Endpoint: {FLASK_URL}/report")
    print(f"  APT Network: {apt_name}")
    print(f"  Evidence Nodes: {len(evidence_data)}")
    
    try:
        # Submit linguistic evidence
        response = requests.post(
            f"{FLASK_URL}/report",
            json={"evidence": evidence_data},
            headers={"Content-Type": "application/json"},
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            print(f"  [SUCCESS] Evidence submitted successfully")
            print(f"  Server Response: {result.get('message', 'Success')}")
            
            # Show what happens next
            print(f"\n[SYSTEM PROCESSING]")
            print(f"  1. Evidence propagated through {apt_name} Bayesian Network")
            print(f"  2. Fuzzy membership values updated for all nodes")
            print(f"  3. Prometheus metrics exported for dashboard visualization")
            print(f"  4. Real-time dashboard updates initiated")
            
            # Wait for metrics to propagate
            print(f"\n[INFO] Waiting for metrics to propagate (5 seconds)...")
            time.sleep(5)
            
            # Get updated metrics and show comparison
            after_apt_metrics = get_apt_metrics(apt_name)
            after_node_metrics = {}
            
            # Get updated metrics for each evidence node
            for node_name in evidence_data.keys():
                after_node_metrics[node_name] = get_node_metrics(node_name)
            
            if after_apt_metrics:
                display_metrics_comparison(apt_name, before_apt_metrics, after_apt_metrics, before_node_metrics, after_node_metrics)
                return True
            else:
                print(f"[WARNING] Could not retrieve updated metrics for {apt_name}")
                return False
        else:
            print(f"  [ERROR] Evidence submission failed: {response.status_code}")
            print(f"  Response: {response.text}")
            return False
            
    except requests.exceptions.RequestException as e:
        print(f"  [ERROR] Error submitting evidence: {e}")
        return False

def wait_for_metrics_update():
    """Wait for metrics to propagate through the system"""
    print("\n[INFO] Waiting for metrics to propagate (5 seconds)...")
    time.sleep(5)

def get_apt_metrics(apt_name):
    """Get current fuzzy membership metrics for an APT"""
    try:
        response = requests.get(f"{FLASK_URL}/metrics", timeout=10)
        if response.status_code == 200:
            metrics_text = response.text
            # Look for fuzzy membership metrics for this APT
            apt_metrics = {}
            for line in metrics_text.split('\n'):
                if f'apt_name="{apt_name}"' in line and 'fuzzy_membership' in line:
                    # Parse metric name and value
                    if 'fuzzy_membership_low' in line:
                        value = float(line.split()[-1])
                        apt_metrics['low'] = value
                    elif 'fuzzy_membership_medium' in line:
                        value = float(line.split()[-1])
                        apt_metrics['medium'] = value
                    elif 'fuzzy_membership_high' in line:
                        value = float(line.split()[-1])
                        apt_metrics['high'] = value
            
            return apt_metrics
        else:
            return {}
            
    except requests.exceptions.RequestException as e:
        return {}

def get_node_metrics(node_name):
    """Get current fuzzy membership metrics for a specific node"""
    try:
        response = requests.get(f"{FLASK_URL}/metrics", timeout=10)
        if response.status_code == 200:
            metrics_text = response.text
            # Look for fuzzy membership metrics for this specific node
            node_metrics = {}
            for line in metrics_text.split('\n'):
                if f'node_name="{node_name}"' in line and 'fuzzy_membership' in line:
                    # Parse metric name and value
                    if 'fuzzy_membership_low' in line:
                        value = float(line.split()[-1])
                        node_metrics['low'] = value
                    elif 'fuzzy_membership_medium' in line:
                        value = float(line.split()[-1])
                        node_metrics['medium'] = value
                    elif 'fuzzy_membership_high' in line:
                        value = float(line.split()[-1])
                        node_metrics['high'] = value
            
            return node_metrics
        else:
            return {}
            
    except requests.exceptions.RequestException as e:
        return {}

def check_metrics_update(apt_name):
    """Check if metrics were updated for the given APT"""
    metrics = get_apt_metrics(apt_name)
    
    if metrics:
        print(f"[SUCCESS] Metrics updated for {apt_name}")
        for risk_level, value in metrics.items():
            print(f"  apt_fuzzy_membership_{risk_level}{{apt_name=\"{apt_name}\"}} {value}")
        return True
    else:
        print(f"[WARNING] No fuzzy metrics found for {apt_name}")
        return False

def display_metrics_comparison(apt_name, before_apt_metrics, after_apt_metrics, before_node_metrics, after_node_metrics):
    """Display before/after metrics comparison with impact analysis for both node and APT levels"""
    
    # Show node-level changes first (what dashboards show)
    print(f"\n[NODE-LEVEL IMPACT ANALYSIS - Evidence Nodes]")
    print(f"=== Node-Level Impact Analysis (Dashboard Data) ===")
    print(f"These values match what you see in the individual Fuzzy APT dashboards:")
    print(f"Note: Values reflect Bayesian Network inference results, not raw evidence values.")
    
    for node_name in before_node_metrics.keys():
        if node_name in after_node_metrics:
            print(f"\n[INFO] Node: {node_name}")
            
            significant_change = False
            for risk_level in ['low', 'medium', 'high']:
                before_val = before_node_metrics[node_name].get(risk_level, 0.0)
                after_val = after_node_metrics[node_name].get(risk_level, 0.0)
                change = after_val - before_val
                
                if abs(change) > 0.01:  # Only show significant changes
                    significant_change = True
                    status = "[SUCCESS]" if change > 0 and risk_level == 'high' else "[INFO]"
                    print(f"  {status} {risk_level.capitalize()} Risk: {before_val:.3f} → {after_val:.3f} (Δ{change:+.3f})")
            
            if not significant_change:
                print(f"  [INFO] No significant changes in fuzzy memberships (BN inference may be conservative)")
    
    # Show APT-level changes (overall impact)
    print(f"\n[APT-LEVEL IMPACT ANALYSIS - {apt_name} Overall Risk]")
    print(f"Risk Level   Before       After        Change       Interpretation")
    print(f"-" * 70)
    
    for risk_level in ['low', 'medium', 'high']:
        before_val = before_apt_metrics.get(risk_level, 0.0)
        after_val = after_apt_metrics.get(risk_level, 0.0)
        change = after_val - before_val
        
        if abs(change) < 0.001:
            change_str = "No change"
            interpretation = "Stable"
        elif change > 0:
            change_str = f"+{change:.3f}"
            if risk_level == 'high':
                interpretation = "[WARNING] Overall threat increased"
            elif risk_level == 'medium':
                interpretation = "[INFO] Overall risk elevated"
            else:
                interpretation = "[INFO] Overall confidence reduced"
        else:
            change_str = f"{change:.3f}"
            if risk_level == 'high':
                interpretation = "[SUCCESS] Overall threat reduced"
            elif risk_level == 'medium':
                interpretation = "[INFO] Overall moderate shift"
            else:
                interpretation = "[SUCCESS] Overall confidence increased"
        
        print(f"{risk_level.upper():<12} {before_val:<12.3f} {after_val:<12.3f} {change_str:<12} {interpretation}")
    
    # Overall assessment
    high_after = after_apt_metrics.get('high', 0.0)
    if high_after > 0.7:
        overall = "[CRITICAL] Immediate attention required"
    elif high_after > 0.4:
        overall = "[HIGH] Enhanced monitoring recommended"
    elif after_apt_metrics.get('medium', 0.0) > 0.5:
        overall = "[MODERATE] Standard procedures"
    else:
        overall = "[LOW] Minimal threat indicators"
    
    print(f"\nOverall Assessment: {overall}")
    
    # Show individual dashboard link for this APT
    print(f"\n[VIEW FUZZY DASHBOARD]")
    print(f"  {apt_name} Node Analysis: {GRAFANA_URL}/dashboards (search for 'Fuzzy APT {apt_name}')")
    print(f"  Main Overview: {GRAFANA_URL}/d/apt-fuzzy-dashboard")

def run_demo_scenario(scenario_name):
    """Run a specific demo scenario"""
    if scenario_name not in DEMO_SCENARIOS:
        print(f"[ERROR] Unknown scenario: {scenario_name}")
        print(f"Available scenarios: {', '.join(DEMO_SCENARIOS.keys())}")
        return False
    
    scenario = DEMO_SCENARIOS[scenario_name]
    print(f"\nRunning scenario: {scenario_name.upper()}")
    print(f"Description: {scenario['description']}")
    print(f"Evidence submissions: {len(scenario['evidence'])}")
    
    successful_submissions = 0
    total_submissions = len(scenario['evidence'])
    
    for i, evidence_item in enumerate(scenario["evidence"], 1):
        apt_name = evidence_item["apt"]
        evidence_data = evidence_item["evidence"]
        description = evidence_item["description"]
        mitre_mapping = evidence_item.get("mitre_mapping", {})
        
        print(f"\n--- Evidence Submission {i}/{len(scenario['evidence'])} ---")
        
        # Submit evidence with MITRE mapping (handles all baseline assessment and comparison internally)
        success = submit_evidence(apt_name, evidence_data, description, mitre_mapping)
        if success:
            successful_submissions += 1
            
            # Brief pause between submissions
            if i < total_submissions:
                time.sleep(3)  # Slightly longer pause for readability
    
    # Final summary
    print(f"\n{'='*60}")
    print(f"DEMO SCENARIO COMPLETE: {scenario_name.upper()}")
    print(f"{'='*60}")
    print(f"Successful submissions: {successful_submissions}/{total_submissions}")
    print(f"Success rate: {(successful_submissions/total_submissions)*100:.1f}%")
    
    print(f"\n[DASHBOARD LINKS - View Real-Time Results]")
    print(f"  Main Fuzzy Overview: {GRAFANA_URL}/d/apt-fuzzy-dashboard")
    print(f"  All Dashboards: {GRAFANA_URL}/dashboards")
    
    # Show individual fuzzy APT dashboards accessed during this demo
    print(f"\n[INDIVIDUAL FUZZY APT DASHBOARDS]")
    apts_in_demo = set()
    for evidence_item in scenario['evidence']:
        apts_in_demo.add(evidence_item['apt'])
    
    print(f"  Access via: {GRAFANA_URL}/dashboards")
    print(f"  Search for individual APT dashboards:")
    for apt_name in sorted(apts_in_demo):
        print(f"    - 'Fuzzy APT {apt_name} - Node-Level Analysis'")
    
    print(f"\n[SYSTEM ENDPOINTS]")
    print(f"  Flask API: {FLASK_URL}")
    print(f"  Prometheus Metrics: {FLASK_URL}/metrics")
    print(f"  Node Information: {FLASK_URL}/nodes")
    
    print(f"\n[SUCCESS] Demo completed successfully!")
    print(f"The Fuzzy Bayesian Network system is now populated with evidence.")
    print(f"Check the FUZZY APT dashboards above to see real-time fuzzy membership analysis.")
    
    return successful_submissions == total_submissions

def main():
    """Main demo execution function"""
    parser = argparse.ArgumentParser(description="Fuzzy Bayesian Network Evidence Demo")
    parser.add_argument("--scenario", default="basic", 
                       choices=list(DEMO_SCENARIOS.keys()),
                       help="Demo scenario to run (default: basic)")
    parser.add_argument("--list-scenarios", action="store_true",
                       help="List available demo scenarios")
    
    args = parser.parse_args()
    
    if args.list_scenarios:
        print("Available Demo Scenarios:")
        print("=" * 40)
        for name, scenario in DEMO_SCENARIOS.items():
            print(f"{name.upper()}: {scenario['description']}")
            print(f"  Evidence items: {len(scenario['evidence'])}")
            print()
        return
    
    print_banner()
    
    # Check service health
    if not check_service_health():
        print("\nERROR: Cannot proceed - Flask service is not available")
        print("Please ensure the service is running with: make start-services")
        sys.exit(1)
    
    # Run the demo scenario
    success = run_demo_scenario(args.scenario)
    
    if success:
        print(f"\nDemo completed successfully!")
        print("The Fuzzy Bayesian Network system is now populated with evidence.")
        print("Check the Grafana dashboards to see real-time fuzzy membership analysis.")
    else:
        print(f"\nWARNING: Demo completed with some issues.")
        print("Check the Flask service logs for more details.")
    
    print(f"\n{'='*80}")

if __name__ == "__main__":
    main()
