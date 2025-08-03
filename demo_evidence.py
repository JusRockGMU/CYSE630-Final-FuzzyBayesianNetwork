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

# Configuration
FLASK_URL = "http://localhost:8000"
GRAFANA_URL = "http://localhost:3000"

# Demo Evidence Scenarios
DEMO_SCENARIOS = {
    "basic": {
        "description": "Basic demonstration with 3 APTs showing different risk levels",
        "evidence": [
            {
                "apt": "OceanLotus",
                "evidence": {"T1566.001": "high", "T1059.001": "moderate", "T1055": "low"},
                "description": "High spearphishing, moderate command execution, low process injection"
            },
            {
                "apt": "BlackBastaRansomware", 
                "evidence": {"T1486": "high", "T1490": "high", "T1083": "moderate"},
                "description": "High data encryption and inhibit recovery, moderate file discovery"
            },
            {
                "apt": "Lazarus",
                "evidence": {"T1566.002": "moderate", "T1204.002": "high", "T1027": "low"},
                "description": "Moderate spearphishing links, high user execution, low obfuscation"
            }
        ]
    },
    
    "advanced": {
        "description": "Advanced demonstration with 5 APTs showing complex attack patterns",
        "evidence": [
            {
                "apt": "OceanLotus",
                "evidence": {"T1566.001": "high", "T1059.001": "high", "T1055": "moderate", "T1083": "high"},
                "description": "Sophisticated multi-stage attack with high confidence indicators"
            },
            {
                "apt": "BlackBastaRansomware",
                "evidence": {"T1486": "high", "T1490": "high", "T1083": "high", "T1082": "moderate"},
                "description": "Active ransomware deployment with system discovery"
            },
            {
                "apt": "Lazarus",
                "evidence": {"T1566.002": "high", "T1204.002": "high", "T1027": "high", "T1105": "moderate"},
                "description": "Advanced persistent threat with obfuscation and ingress transfer"
            },
            {
                "apt": "APT29",
                "evidence": {"T1078": "high", "T1021.001": "moderate", "T1547.001": "high"},
                "description": "Valid account abuse with persistence mechanisms"
            },
            {
                "apt": "FIN7",
                "evidence": {"T1566.001": "moderate", "T1204.002": "high", "T1055": "high", "T1027": "moderate"},
                "description": "Financial threat actor with process injection capabilities"
            }
        ]
    },
    
    "comprehensive": {
        "description": "Comprehensive demonstration across 10 APTs with varied attack vectors",
        "evidence": [
            {
                "apt": "OceanLotus",
                "evidence": {"T1566.001": "high", "T1059.001": "high", "T1055": "high", "T1083": "high", "T1027": "moderate"},
                "description": "Full-spectrum APT activity with multiple high-confidence indicators"
            },
            {
                "apt": "BlackBastaRansomware",
                "evidence": {"T1486": "high", "T1490": "high", "T1083": "high", "T1082": "high", "T1057": "moderate"},
                "description": "Active ransomware with comprehensive system reconnaissance"
            },
            {
                "apt": "Lazarus",
                "evidence": {"T1566.002": "high", "T1204.002": "high", "T1027": "high", "T1105": "high", "T1078": "moderate"},
                "description": "Nation-state actor with advanced evasion techniques"
            },
            {
                "apt": "APT29",
                "evidence": {"T1078": "high", "T1021.001": "high", "T1547.001": "high", "T1055": "moderate", "T1027": "high"},
                "description": "Cozy Bear with persistence and lateral movement"
            },
            {
                "apt": "FIN7",
                "evidence": {"T1566.001": "high", "T1204.002": "high", "T1055": "high", "T1027": "high", "T1083": "moderate"},
                "description": "Carbanak financial threat with advanced techniques"
            },
            {
                "apt": "APT1",
                "evidence": {"T1566.001": "moderate", "T1059.001": "high", "T1083": "high", "T1082": "moderate"},
                "description": "Comment Crew with command execution and discovery"
            },
            {
                "apt": "Emotet",
                "evidence": {"T1566.001": "high", "T1204.002": "high", "T1055": "moderate", "T1027": "moderate"},
                "description": "Banking trojan with email-based initial access"
            },
            {
                "apt": "TrickBot",
                "evidence": {"T1566.001": "moderate", "T1055": "high", "T1083": "high", "T1027": "high"},
                "description": "Modular banking trojan with reconnaissance capabilities"
            },
            {
                "apt": "Ryuk",
                "evidence": {"T1486": "high", "T1490": "high", "T1083": "moderate", "T1057": "high"},
                "description": "Targeted ransomware with process discovery"
            },
            {
                "apt": "Conti",
                "evidence": {"T1486": "high", "T1490": "high", "T1083": "high", "T1082": "high", "T1027": "moderate"},
                "description": "Ransomware-as-a-Service with comprehensive system mapping"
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

def submit_evidence(apt_name, evidence_data, description):
    """Submit evidence for a specific APT"""
    print(f"\n[{apt_name}] Submitting evidence: {description}")
    print(f"Evidence data: {evidence_data}")
    
    try:
        # Submit linguistic evidence (wrap in 'evidence' field as expected by Flask service)
        payload = {"evidence": evidence_data}
        response = requests.post(
            f"{FLASK_URL}/report",
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            print(f"[SUCCESS] Evidence submitted successfully")
            print(f"  Response: {result.get('message', 'Success')}")
            return True
        else:
            print(f"[ERROR] Evidence submission failed: {response.status_code}")
            print(f"  Response: {response.text}")
            return False
            
    except requests.exceptions.RequestException as e:
        print(f"[ERROR] Error submitting evidence: {e}")
        return False

def wait_for_metrics_update():
    """Wait for metrics to propagate through the system"""
    print("\n[INFO] Waiting for metrics to propagate (5 seconds)...")
    time.sleep(5)

def check_metrics_update(apt_name):
    """Check if metrics were updated for the APT"""
    try:
        response = requests.get(f"{FLASK_URL}/metrics", timeout=5)
        if response.status_code == 200:
            metrics_text = response.text
            # Look for APT-specific fuzzy metrics
            apt_metrics = [line for line in metrics_text.split('\n') 
                          if f'apt_name="{apt_name}"' in line and 'fuzzy_membership' in line]
            
            if apt_metrics:
                print(f"[SUCCESS] Metrics updated for {apt_name}")
                for metric in apt_metrics[:3]:  # Show first 3 metrics
                    print(f"  {metric}")
                return True
            else:
                print(f"[WARNING] No fuzzy metrics found for {apt_name}")
                return False
        else:
            print(f"[ERROR] Failed to fetch metrics: {response.status_code}")
            return False
            
    except requests.exceptions.RequestException as e:
        print(f"[ERROR] Error checking metrics: {e}")
        return False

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
    
    for i, evidence_item in enumerate(scenario['evidence'], 1):
        print(f"\n--- Evidence Submission {i}/{total_submissions} ---")
        
        success = submit_evidence(
            evidence_item['apt'],
            evidence_item['evidence'], 
            evidence_item['description']
        )
        
        if success:
            successful_submissions += 1
            wait_for_metrics_update()
            check_metrics_update(evidence_item['apt'])
        
        # Brief pause between submissions
        if i < total_submissions:
            time.sleep(2)
    
    # Final summary
    print(f"\n{'='*60}")
    print(f"DEMO SCENARIO COMPLETE: {scenario_name.upper()}")
    print(f"{'='*60}")
    print(f"Successful submissions: {successful_submissions}/{total_submissions}")
    print(f"Success rate: {(successful_submissions/total_submissions)*100:.1f}%")
    
    if successful_submissions > 0:
        print(f"\nView real-time results:")
        print(f"  Main Dashboard: {GRAFANA_URL}/d/apt-fuzzy-dashboard")
        print(f"  Individual APT Dashboards: {GRAFANA_URL}/dashboards")
        print(f"  Metrics Endpoint: {FLASK_URL}/metrics")
    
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
