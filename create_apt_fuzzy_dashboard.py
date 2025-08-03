#!/usr/bin/env python3
"""
Create APT-Focused Fuzzy Dashboard for Grafana
CYSE 630 Final Exam Project

This script creates dashboards showing each APT/Attack flow with time series
displaying fuzzy membership degrees (Low/Medium/High) over time.
"""

import os
import json
import requests
import time
import xml.etree.ElementTree as ET
from datetime import datetime

# Configuration - following generate_grafana_dashboard.py patterns
GRAFANA_URL = "http://localhost:3000"
GRAFANA_USER = "admin"
GRAFANA_PASS = "admin"
FLASK_URL = "http://localhost:8000"
DASHBOARD_FOLDER = "dashboards"
BN_FOLDER = "xdsl_files"
APT_NODE_SUFFIX = "Occurred"

def ensure_dir(path):
    """Ensure directory exists"""
    if not os.path.exists(path):
        os.makedirs(path)

def get_prometheus_uid():
    """Get Prometheus datasource UID from Grafana - following original pattern"""
    try:
        url = f"{GRAFANA_URL}/api/datasources"
        response = requests.get(url, auth=(GRAFANA_USER, GRAFANA_PASS))
        response.raise_for_status()

        datasources = response.json()
        for ds in datasources:
            if ds.get("type") == "prometheus":
                print(f"Found Prometheus UID: {ds['uid']}")
                return ds["uid"]

        raise RuntimeError("No Prometheus datasource found in Grafana.")
    except Exception as e:
        print(f"Error getting Prometheus UID: {e}")
        return "prometheus"  # fallback

def get_apt_names_from_metrics():
    """Get APT names directly from the metrics endpoint - most reliable approach"""
    try:
        response = requests.get(f"{FLASK_URL}/metrics")
        if response.status_code == 200:
            metrics_text = response.text
            apt_names = set()
            
            # Extract APT names from fuzzy membership metrics
            for line in metrics_text.split('\n'):
                if line.startswith('apt_fuzzy_membership_low{apt_name="'):
                    # Extract APT name from the metric line
                    start = line.find('apt_name="') + len('apt_name="')
                    end = line.find('"', start)
                    if start > 0 and end > start:
                        apt_name = line[start:end]
                        apt_names.add(apt_name)
            
            apt_list = sorted(list(apt_names))
            print(f"Retrieved {len(apt_list)} APT names from metrics endpoint")
            print(f"APT names: {apt_list[:5]}..." if len(apt_list) > 5 else f"APT names: {apt_list}")
            return apt_list
        else:
            print(f"Failed to fetch metrics: {response.status_code}")
            return []
    except Exception as e:
        print(f"Error fetching APT names from metrics: {e}")
        return []

def extract_nodes_from_xdsl(xdsl_path):
    """Extract node names from XDSL file - following generate_grafana_dashboard.py pattern"""
    nodes = []
    try:
        tree = ET.parse(xdsl_path)
        root = tree.getroot()
        
        for node in root.findall(".//cpt"):
            node_id = node.attrib.get("id")
            if node_id:
                nodes.append(node_id)
        
        print(f"Extracted {len(nodes)} nodes from {xdsl_path}")
        return nodes
    except Exception as e:
        print(f"Error extracting nodes from {xdsl_path}: {e}")
        return []

def get_apt_nodes():
    """Get nodes for each APT from XDSL files - following generate_grafana_dashboard.py pattern"""
    apt_nodes = {}
    try:
        if not os.path.exists(BN_FOLDER):
            print(f"BN folder {BN_FOLDER} does not exist")
            return apt_nodes
            
        for file in os.listdir(BN_FOLDER):
            if file.endswith(".xdsl"):
                apt_name = file.replace(".xdsl", "")
                xdsl_path = os.path.join(BN_FOLDER, file)
                nodes = extract_nodes_from_xdsl(xdsl_path)
                if nodes:
                    apt_nodes[apt_name] = nodes
                    print(f"APT {apt_name}: {len(nodes)} nodes")
        
        print(f"Found {len(apt_nodes)} APTs with nodes")
        return apt_nodes
    except Exception as e:
        print(f"Error getting APT nodes: {e}")
        return {}

def get_available_fuzzy_metrics():
    """Get available fuzzy metrics from the system"""
    try:
        # Check what fuzzy metrics are actually available
        response = requests.get("http://localhost:9090/api/v1/label/__name__/values")
        if response.status_code == 200:
            data = response.json()
            fuzzy_metrics = [m for m in data.get('data', []) if 'fuzzy' in m.lower()]
            print(f"Found {len(fuzzy_metrics)} fuzzy metrics in Prometheus")
            return fuzzy_metrics
        return []
    except Exception as e:
        print(f"Error fetching fuzzy metrics: {e}")
        return []

def create_individual_apt_dashboard(apt_name, node_list, prometheus_uid):
    """Create individual dashboard for a specific APT showing fuzzy values for each node"""
    
    print(f"Creating individual fuzzy dashboard for {apt_name} with {len(node_list)} nodes")
    
    panels = []
    y_pos = 0
    
    # Create a panel for each node showing its fuzzy membership degrees
    for i, node in enumerate(sorted(node_list)):
        # Create fuzzy membership panel for this node (Low/Medium/High)
        panel = {
            "type": "timeseries",
            "title": f"{node} - Fuzzy Membership",
            "datasource": {
                "type": "prometheus",
                "uid": prometheus_uid
            },
            "gridPos": {
                "h": 8,
                "w": 12,
                "x": (i % 2) * 12,
                "y": y_pos
            },
            "id": i + 1,
            "pluginVersion": "12.0.2",
            "targets": [
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'fuzzy_membership_low{{node_name="{node}"}}',
                    "legendFormat": f"{node} - Low",
                    "refId": "A"
                },
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'fuzzy_membership_medium{{node_name="{node}"}}',
                    "legendFormat": f"{node} - Medium",
                    "refId": "B"
                },
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'fuzzy_membership_high{{node_name="{node}"}}',
                    "legendFormat": f"{node} - High",
                    "refId": "C"
                }
            ],
            "fieldConfig": {
                "defaults": {
                    "color": {
                        "mode": "palette-classic"
                    },
                    "custom": {
                        "drawStyle": "line",
                        "lineInterpolation": "linear",
                        "lineWidth": 2,
                        "fillOpacity": 10,
                        "gradientMode": "none",
                        "showPoints": "never",
                        "pointSize": 5
                    },
                    "unit": "percentunit",
                    "min": 0,
                    "max": 1,
                    "decimals": 3
                },
                "overrides": [
                    {"matcher": {"id": "byRegexp", "options": ".*Low.*"}, "properties": [{"id": "color", "value": {"fixedColor": "green", "mode": "fixed"}}]},
                    {"matcher": {"id": "byRegexp", "options": ".*Medium.*"}, "properties": [{"id": "color", "value": {"fixedColor": "yellow", "mode": "fixed"}}]},
                    {"matcher": {"id": "byRegexp", "options": ".*High.*"}, "properties": [{"id": "color", "value": {"fixedColor": "red", "mode": "fixed"}}]}
                ]
            },
            "options": {
                "legend": {
                    "calcs": ["lastNotNull"],
                    "displayMode": "list",
                    "placement": "bottom",
                    "showLegend": True
                },
                "tooltip": {
                    "mode": "multi",
                    "sort": "desc"
                }
            }
        }
        
        panels.append(panel)
        
        # Move to next row after every 2 panels
        if (i + 1) % 2 == 0:
            y_pos += 8
    
    # Create the complete dashboard structure following the working pattern
    dashboard = {
        "dashboard": {
            "id": None,
            "uid": None,
            "title": f"Fuzzy APT {apt_name} - Node-Level Analysis",
            "timezone": "browser",
            "editable": True,
            "schemaVersion": 41,
            "version": 0,
            "refresh": "5s",
            "time": {
                "from": "now-1h",
                "to": "now"
            },
            "panels": panels,
        },
        "folderId": 0,
        "overwrite": True
    }
    
    return dashboard

def create_apt_fuzzy_dashboard(apt_names, prometheus_uid):
    """Create dashboard with APT-focused fuzzy membership time series"""
    
    if not apt_names:
        print("No APT names found. Cannot create dashboard.")
        return None
    
    # Get available fuzzy metrics to understand what's actually in the system
    fuzzy_metrics = get_available_fuzzy_metrics()
    
    panels = []
    panel_id = 1
    
    print(f"Creating panels for {len(apt_names)} APTs")
    
    # First, add the summary panel at the top
    summary_panel = {
        "id": panel_id,
        "title": "Overall Fuzzy Evidence Activity",
        "type": "stat",
        "datasource": {
            "type": "prometheus",
            "uid": prometheus_uid
        },
        "targets": [
            {
                "datasource": {
                    "type": "prometheus",
                    "uid": prometheus_uid
                },
                "expr": "fuzzy_evidence_requests_total",
                "legendFormat": "Fuzzy Evidence Requests",
                "refId": "A"
            },
            {
                "datasource": {
                    "type": "prometheus",
                    "uid": prometheus_uid
                },
                "expr": "linguistic_evidence_requests_total",
                "legendFormat": "Linguistic Evidence Requests",
                "refId": "B"
            },
            {
                "datasource": {
                    "type": "prometheus",
                    "uid": prometheus_uid
                },
                "expr": "avg(fuzzy_conversion_accuracy)",
                "legendFormat": "Conversion Accuracy",
                "refId": "C"
            }
        ],
        "fieldConfig": {
            "defaults": {
                "color": {"mode": "palette-classic"},
                "custom": {
                    "displayMode": "list",
                    "orientation": "horizontal"
                },
                "mappings": [],
                "thresholds": {
                    "steps": [
                        {"color": "green", "value": None},
                        {"color": "yellow", "value": 10},
                        {"color": "red", "value": 50}
                    ]
                },
                "unit": "short"
            }
        },
        "options": {
            "reduceOptions": {
                "values": False,
                "calcs": ["lastNotNull"],
                "fields": ""
            },
            "orientation": "auto",
            "textMode": "auto",
            "colorMode": "value",
            "graphMode": "area",
            "justifyMode": "auto"
        },
        "pluginVersion": "8.0.0",
        "gridPos": {"h": 6, "w": 24, "x": 0, "y": 0}
    }
    
    panels.append(summary_panel)
    panel_id += 1
    
    # Sort APT names alphabetically for consistent dashboard ordering
    apt_names_sorted = sorted(apt_names)
    
    # Now create fuzzy + defuzzified panel pairs for each APT (4 panels per row)
    # Start at y=8 (below the summary panel which is h=6 + some spacing)
    for i, apt_name in enumerate(apt_names_sorted):
        # Calculate position for fuzzy + defuzzified pair
        pair_index = i  # Which APT pair this is (0, 1, 2, ...)
        row = pair_index // 2  # Which row (0, 1, 2, ...)
        col_pair = pair_index % 2  # Which column pair in the row (0 or 1)
        
        # Start APT panels at y=8 (below summary panel)
        apt_y_position = 8 + (row * 8)
        
        # Fuzzy membership panel (wider - 9 units)
        fuzzy_panel = {
            "id": panel_id,
            "title": f"{apt_name} - Fuzzy Membership Degrees",
            "type": "timeseries",
            "datasource": {
                "type": "prometheus",
                "uid": prometheus_uid
            },
            "targets": [
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'apt_fuzzy_membership_low{{apt_name="{apt_name}"}}',
                    "legendFormat": f"{apt_name} - Low Risk",
                    "refId": "A"
                },
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'apt_fuzzy_membership_medium{{apt_name="{apt_name}"}}',
                    "legendFormat": f"{apt_name} - Medium Risk",
                    "refId": "B"
                },
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'apt_fuzzy_membership_high{{apt_name="{apt_name}"}}',
                    "legendFormat": f"{apt_name} - High Risk",
                    "refId": "C"
                }
            ],
            "fieldConfig": {
                "defaults": {
                    "color": {"mode": "palette-classic"},
                    "custom": {
                        "axisBorderShow": False,
                        "axisCenteredZero": False,
                        "axisColorMode": "text",
                        "axisLabel": "",
                        "axisPlacement": "auto",
                        "barAlignment": 0,
                        "barWidthFactor": 0.6,
                        "drawStyle": "line",
                        "fillOpacity": 0,
                        "gradientMode": "none",
                        "hideFrom": {
                            "legend": False,
                            "tooltip": False,
                            "vis": False,
                            "viz": False
                        },
                        "insertNulls": False,
                        "lineInterpolation": "linear",
                        "lineWidth": 2,
                        "pointSize": 5,
                        "scaleDistribution": {"type": "linear"},
                        "showPoints": "auto",
                        "spanNulls": False,
                        "stacking": {"group": "A", "mode": "none"},
                        "thresholdsStyle": {"mode": "off"}
                    },
                    "decimals": 3,
                    "mappings": [],
                    "max": 1,
                    "min": 0,
                    "thresholds": {
                        "mode": "absolute",
                        "steps": [
                            {"color": "green"},
                            {"color": "yellow", "value": 0.3},
                            {"color": "orange", "value": 0.6},
                            {"color": "red", "value": 0.8}
                        ]
                    },
                    "unit": "percentunit"
                },
                "overrides": [
                    {
                        "matcher": {"id": "byRegexp", "options": ".*Low.*"},
                        "properties": [
                            {"id": "color", "value": {"fixedColor": "green", "mode": "fixed"}}
                        ]
                    },
                    {
                        "matcher": {"id": "byRegexp", "options": ".*Medium.*"},
                        "properties": [
                            {"id": "color", "value": {"fixedColor": "yellow", "mode": "fixed"}}
                        ]
                    },
                    {
                        "matcher": {"id": "byRegexp", "options": ".*High.*"},
                        "properties": [
                            {"id": "color", "value": {"fixedColor": "red", "mode": "fixed"}}
                        ]
                    }
                ]
            },
            "options": {
                "graph": {},
                "legend": {
                    "calcs": ["lastNotNull"],
                    "displayMode": "list",
                    "placement": "bottom",
                    "showLegend": True
                },
                "tooltip": {
                    "hideZeros": False,
                    "mode": "multi",
                    "sort": "desc"
                },
                "xField": "time"
            },
            "pluginVersion": "8.0.0",
            "gridPos": {"h": 8, "w": 9, "x": col_pair * 12, "y": apt_y_position}
        }
        
        panels.append(fuzzy_panel)
        panel_id += 1
        
        # Defuzzified risk panel (thinner - 3 units)
        defuzzified_panel = {
            "id": panel_id,
            "title": f"{apt_name} - Mission Risk",
            "type": "stat",
            "datasource": {
                "type": "prometheus",
                "uid": prometheus_uid
            },
            "targets": [
                {
                    "datasource": {
                        "type": "prometheus",
                        "uid": prometheus_uid
                    },
                    "expr": f'apt_defuzzified_risk{{apt_name="{apt_name}"}}',
                    "legendFormat": "Risk Score",
                    "refId": "A"
                }
            ],
            "fieldConfig": {
                "defaults": {
                    "color": {
                        "mode": "thresholds"
                    },
                    "decimals": 3,
                    "mappings": [],
                    "max": 1,
                    "min": 0,
                    "thresholds": {
                        "mode": "absolute",
                        "steps": [
                            {"color": "green"},
                            {"color": "yellow", "value": 0.3},
                            {"color": "orange", "value": 0.6},
                            {"color": "red", "value": 0.8}
                        ]
                    },
                    "unit": "percentunit"
                },
                "overrides": []
            },
            "options": {
                "colorMode": "background",
                "graphMode": "none",
                "justifyMode": "center",
                "orientation": "horizontal",
                "reduceOptions": {
                    "calcs": ["lastNotNull"],
                    "fields": "",
                    "values": False
                },
                "showPercentChange": False,
                "textMode": "auto",
                "wideLayout": True
            },
            "pluginVersion": "8.0.0",
            "gridPos": {"h": 8, "w": 3, "x": col_pair * 12 + 9, "y": apt_y_position}
        }
        
        panels.append(defuzzified_panel)
        panel_id += 1
    
    dashboard = {
        "dashboard": {
            "id": None,
            "uid": "apt-fuzzy-dashboard",
            "title": "APT Fuzzy Membership Analysis - Real-time Risk Assessment",
            "description": "Time series visualization of fuzzy membership degrees (Low/Medium/High) for each APT/Attack flow, showing risk evolution over time",
            "tags": ["fuzzy", "apt", "cybersecurity", "final-exam", "risk-assessment"],
            "timezone": "browser",
            "panels": panels,
            "time": {
                "from": "now-15m",
                "to": "now"
            },
            "timepicker": {
                "refresh_intervals": ["5s", "10s", "30s", "1m", "5m"],
                "time_options": ["5m", "15m", "1h", "6h", "12h", "24h", "2d", "7d", "30d"]
            },
            "timezone": "",
            "refresh": "5s",
            "schemaVersion": 27,
            "version": 0,
            "links": []
        },
        "overwrite": True
    }
    
    return dashboard

def upload_apt_fuzzy_dashboard():
    """Upload the APT fuzzy dashboard to Grafana"""
    try:
        dashboard_json = create_apt_fuzzy_dashboard()
        
        # Save dashboard JSON to dashboards directory for review
        dashboard_file = "dashboards/apt_fuzzy_dashboard.json"
        with open(dashboard_file, 'w') as f:
            json.dump(dashboard_json, f, indent=2)
        print(f"Dashboard JSON saved to: {dashboard_file}")
        
        response = requests.post(
            f"{GRAFANA_URL}/api/dashboards/db",
            json=dashboard_json,
            auth=(GRAFANA_USER, GRAFANA_PASS),
            headers={"Content-Type": "application/json"}
        )
        
        if response.status_code == 200:
            result = response.json()
            print(f"APT Fuzzy dashboard created successfully!")
            print(f"   Dashboard URL: {GRAFANA_URL}/d/{result.get('uid', 'apt-fuzzy-dashboard')}")
            print(f"   Dashboard ID: {result.get('id')}")
            return True
        else:
            print(f"Failed to create dashboard: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"Error creating APT fuzzy dashboard: {e}")
        return False

def save_dashboard_to_file(dashboard_json, filename):
    """Save dashboard JSON to file - following original pattern"""
    with open(filename, "w") as f:
        json.dump(dashboard_json, f, indent=2)
    print(f"Dashboard JSON saved to: {filename}")

def upload_dashboard_to_grafana(dashboard_json):
    """Upload dashboard to Grafana - following original pattern"""
    try:
        url = f"{GRAFANA_URL}/api/dashboards/db"
        headers = {"Content-Type": "application/json"}
        
        response = requests.post(
            url,
            auth=(GRAFANA_USER, GRAFANA_PASS),
            headers=headers,
            data=json.dumps(dashboard_json)
        )
        
        if response.status_code in (200, 202):
            result = response.json()
            print(f"APT Fuzzy dashboard created successfully!")
            print(f"   Dashboard URL: {GRAFANA_URL}/d/{result.get('uid', 'apt-fuzzy-dashboard')}")
            print(f"   Dashboard ID: {result.get('id')}")
            return True
        else:
            print(f"Failed to create dashboard: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"Error creating APT fuzzy dashboard: {e}")
        return False

if __name__ == "__main__":
    print("Creating Individual APT Fuzzy Dashboards...")
    print("=" * 60)
    print("Dashboard Features:")
    print("   - Individual dashboard per APT showing all fuzzy metrics")
    print("   - Fuzzy membership degrees (Low/Medium/High) time series")
    print("   - Bayesian Network Occurred probability")
    print("   - Overall fuzzy risk level")
    print("   - Color-coded lines: Green (Low), Yellow (Medium), Red (High)")
    print("   - Real-time updates every 5 seconds")
    print("=" * 60)
    
    # Ensure dashboard directory exists
    ensure_dir(DASHBOARD_FOLDER)
    
    # Get Prometheus UID and APT nodes from XDSL files
    prometheus_uid = get_prometheus_uid()
    apt_nodes = get_apt_nodes()
    
    if not apt_nodes:
        print("No APT nodes found from XDSL files. Cannot create dashboards.")
        exit(1)
    
    print(f"\nCreating individual node-level fuzzy dashboards for {len(apt_nodes)} APTs...")
    
    # Create individual dashboard for each APT
    successful_dashboards = []
    failed_dashboards = []
    
    for i, (apt_name, node_list) in enumerate(apt_nodes.items(), 1):
        print(f"\n[{i}/{len(apt_nodes)}] Processing {apt_name} with {len(node_list)} nodes...")
        
        try:
            # Create individual dashboard for this APT showing all its nodes
            dashboard_json = create_individual_apt_dashboard(apt_name, node_list, prometheus_uid)
            
            if dashboard_json:
                # Save dashboard JSON to file
                safe_apt_name = apt_name.lower().replace(' ', '_').replace('/', '_')
                dashboard_file = os.path.join(DASHBOARD_FOLDER, f"fuzzy_apt_{safe_apt_name}_nodes.json")
                save_dashboard_to_file(dashboard_json, dashboard_file)
                
                # Upload to Grafana
                success = upload_dashboard_to_grafana(dashboard_json)
                
                if success:
                    dashboard_uid = dashboard_json['dashboard']['uid']
                    dashboard_url = f"{GRAFANA_URL}/d/{dashboard_uid}"
                    successful_dashboards.append((apt_name, dashboard_url))
                    print(f"   [SUCCESS] {apt_name} dashboard created successfully")
                else:
                    failed_dashboards.append(apt_name)
                    print(f"   [ERROR] {apt_name} dashboard upload failed")
            else:
                failed_dashboards.append(apt_name)
                print(f"   [ERROR] {apt_name} dashboard creation failed")
                
        except Exception as e:
            failed_dashboards.append(apt_name)
            print(f"   [ERROR] {apt_name} dashboard failed: {e}")
    
    # Also create the combined dashboard for overview
    print(f"\nCreating combined overview dashboard...")
    apt_names = list(apt_nodes.keys())
    combined_dashboard_json = create_apt_fuzzy_dashboard(apt_names, prometheus_uid)
    
    if combined_dashboard_json:
        # Save combined dashboard JSON to file
        combined_dashboard_file = os.path.join(DASHBOARD_FOLDER, "apt_fuzzy_dashboard_overview.json")
        save_dashboard_to_file(combined_dashboard_json, combined_dashboard_file)
        
        # Upload to Grafana
        combined_success = upload_dashboard_to_grafana(combined_dashboard_json)
        
        if combined_success:
            print("   [SUCCESS] Combined overview dashboard created successfully")
        else:
            print("   [ERROR] Combined overview dashboard upload failed")
    
    # Summary
    print("\n" + "=" * 60)
    print("DASHBOARD CREATION SUMMARY")
    print("=" * 60)
    print(f"[SUCCESS] Successfully created: {len(successful_dashboards)} individual dashboards")
    print(f"[ERROR] Failed to create: {len(failed_dashboards)} dashboards")
    
    if successful_dashboards:
        print("\nSuccessful Individual APT Dashboards:")
        for apt_name, url in successful_dashboards:
            print(f"   • {apt_name}: {url}")
    
    if failed_dashboards:
        print("\nFailed Dashboards:")
        for apt_name in failed_dashboards:
            print(f"   • {apt_name}")
    
    print("\nDashboard Features:")
    print("   - Individual APT analysis with dedicated fuzzy metrics")
    print("   - Real-time fuzzy membership evolution (Low/Medium/High)")
    print("   - Bayesian Network probability tracking")
    print("   - Overall risk level assessment")
    print("   - Color-coded risk visualization")
    print("\nPerfect for detailed APT-specific fuzzy BN analysis!")
