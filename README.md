# Fuzzy Bayesian Network (FBN) System for Cybersecurity Risk Assessment

**CYSE 630 Final Exam Project - Intelligent Cyber Situational Awareness**

This project implements a comprehensive **Fuzzy Bayesian Network (FBN)** system that combines fuzzy logic with probabilistic reasoning for advanced cybersecurity risk assessment. The system handles linguistic uncertainty from executive-level reports and provides adaptive cyber risk assessment through real-time monitoring dashboards with mission-level insights.

## Key Features

### **Fuzzy Logic Integration**
- **Linguistic Variables**: Low/Medium/High, rare/likely/severe fuzzy sets
- **Triangular Membership Functions**: Adaptive fuzzy set parameters
- **Linguistic Evidence Processing**: Executive-level report integration
- **Fuzzy-to-Crisp Conversion**: Seamless BN integration

### **ANFIS Adaptive Learning**
- **Adaptive Neuro-Fuzzy Inference System**: Self-tuning parameters
- **Real-time Learning**: Evidence-based parameter adjustment
- **Gradient-based Optimization**: Membership function evolution
- **Performance Improvement**: Reduced false positives over time

### **Advanced Bayesian Networks**
- **Noisy-OR + Fuzzy Aggregation**: Hybrid reasoning engine
- **Node-level Fuzzy Memberships**: Every node has Low/Medium/High values
- **APT-specific Networks**: Independent attack flow modeling
- **Real-time Inference**: Dynamic belief propagation

### **Mission-Level Intelligence**
- **Business Risk Assessment**: Defuzzified mission risk scores
- **Executive Dashboards**: Human-readable risk interpretations
- **Real-time Monitoring**: Live fuzzy membership visualization
- **Comprehensive Coverage**: 39 APT attack flows supported

## 🧠 Fuzzy Bayesian Network Architecture

### **Fuzzy Logic Foundation**

The FBN system transforms traditional binary Bayesian Networks into fuzzy reasoning engines:

#### **Fuzzy Variables and Membership Functions**
```python
# Triangular membership functions for cybersecurity risk
Low Risk:    center=0.2, width=0.3  # Minimal threat indicators
Medium Risk: center=0.5, width=0.3  # Moderate threat activity  
High Risk:   center=0.8, width=0.3  # Severe threat patterns
```

#### **Linguistic Terms Supported**
- **Primary**: Low, Medium, High
- **Synonyms**: rare/unlikely, moderate/possible, likely/severe
- **Executive Language**: "System compromise likelihood is **likely**"
- **Technical Mapping**: "likely" → High membership (0.8 center)

### **ANFIS Integration**

Adaptive Neuro-Fuzzy Inference System provides learning capabilities:

#### **Learning Process**
1. **Evidence Submission**: Linguistic or fuzzy evidence input
2. **Parameter Adaptation**: Membership function centers/widths adjust
3. **Rule Weight Optimization**: Fuzzy rule strengths evolve
4. **Performance Feedback**: System learns from operational data

#### **Adaptation Benefits**
- **Threat Signature Evolution**: Adapts to new attack patterns
- **False Positive Reduction**: Learns optimal detection thresholds
- **Contextual Awareness**: Adjusts to organizational threat landscape

### **Hybrid Reasoning Engine**

#### **Noisy-OR + Fuzzy Aggregation**
```python
# Traditional Noisy-OR: P(E=False|C1...Cn) = ∏(1-θi)
# Fuzzy Enhancement: Each θi becomes fuzzy membership degree
fuzzy_influence = defuzzify(fuzzy_memberships[parent_i])
noisy_or_probability = 1 - ∏(1 - fuzzy_influence_i)
```

#### **Node-Level Fuzzy Processing**
Every node in every APT network exposes:
- `fuzzy_membership_low{node_name="..."}`
- `fuzzy_membership_medium{node_name="..."}`  
- `fuzzy_membership_high{node_name="..."}`

## Quick Start

### **Complete FBN System Setup**

Get the full Fuzzy Bayesian Network system running in under 2 minutes:

### **Prerequisites**

1. **Python Environment**: Activate the conda environment with pysmile:
   ```bash
   conda activate midterm_env
   ```

2. **System Dependencies**:
   ```bash
   # Install Prometheus
   brew install prometheus
   
   # Install Grafana  
   brew install grafana
   
   # Install jq for JSON processing
   brew install jq
   ```

### **One-Command FBN System Launch**

Start the complete Fuzzy Bayesian Network system:

```bash
make start-fbn
```

This single command:
- Downloads 39 APT attack flow JSONs
- Generates Bayesian Networks (.xdsl files)
- Starts Prometheus (port 9090)
- Starts FBN Flask service (port 8000)
- Starts Grafana (port 3000)
- Creates fuzzy dashboards with mission-level risk assessment

### **🧪 ANFIS Learning Demonstration**

Demonstrate adaptive fuzzy learning capabilities:

```bash
python demo_anfis_learning.py
```

### **Dashboard Access**

- **Grafana**: http://localhost:3000 (admin/admin)
- **Prometheus**: http://localhost:9090
- **Flask API**: http://localhost:8000

## Demo System

The project includes a comprehensive demonstration system with multiple evidence scenarios to showcase the Fuzzy Bayesian Network capabilities.

### **Available Demo Scenarios**

#### **Basic Demo (3 APTs)**
```bash
make demo-basic
```
Demonstrates different risk levels across OceanLotus, BlackBastaRansomware, and Lazarus APTs.

#### **Advanced Demo (5 APTs)**
```bash
make demo-advanced
```
Shows complex attack patterns with sophisticated multi-stage attacks across 5 major APTs.

#### **Comprehensive Demo (10 APTs)**
```bash
make demo-comprehensive
```
Full-spectrum demonstration across 10 APTs with varied attack vectors and risk levels.

#### **ANFIS Learning Demo**
```bash
make demo-anfis
```
Demonstrates adaptive neuro-fuzzy learning with parameter adjustment over time.

#### **Complete System Demo**
```bash
make demo-full
```
Starts all services, runs comprehensive evidence submission, and generates all dashboards.

### **Demo Features**
- **Multi-layer Evidence**: Each scenario includes multiple evidence types per APT
- **Real-time Updates**: Watch fuzzy membership values change in dashboards
- **Professional Output**: Clean, business-friendly reporting
- **Health Checks**: Automatic service validation before demo execution
- **Metrics Verification**: Confirms evidence propagation through the system

### **Demo Evidence Examples**
```python
# High-confidence multi-stage attack
{
    "T1566.001": "high",     # Spearphishing attachment
    "T1059.001": "high",     # Command execution
    "T1055": "moderate",      # Process injection
    "T1083": "high"           # File discovery
}
```

## API Endpoints

### **Linguistic Evidence Submission**
```bash
curl -X POST http://localhost:8000/report \
  -H "Content-Type: application/json" \
  -d '{"evidence": {
    "T1059.001": "severe",
    "PowerShell_attack_action_0d573bcd": "likely",
    "Spearphishing_Attachment_attack_action_8196f7e1": "high"
  }}'
```

### **Fuzzy Evidence Submission**
```bash
curl -X POST http://localhost:8000/fuzzy-evidence \
  -H "Content-Type: application/json" \
  -d '{"evidence": {
    "T1059.001": {"low": 0.1, "medium": 0.2, "high": 0.7}
  }}'
```

### **System State Queries**
```bash
# Get all nodes across APTs
curl http://localhost:8000/nodes

# Get current inference state
curl http://localhost:8000/inference

# Get Prometheus metrics
curl http://localhost:8000/metrics
```

## Dashboard Visualization

### **Fuzzy APT Dashboards**

The system generates comprehensive fuzzy dashboards for each APT:

#### **Per-APT Node Analysis**
- **Individual APT Dashboards**: Each APT gets its own dashboard showing fuzzy memberships for every node
- **Real-time Time Series**: Live visualization of Low/Medium/High risk levels
- **Color-coded Lines**: Green (Low), Yellow (Medium), Red (High) for instant visual assessment
- **Dashboard Titles**: "Fuzzy APT [APT_Name]" for clear identification

#### **Combined Overview Dashboard**
- **All APTs Summary**: Single dashboard showing all APT risk levels
- **Mission-Level Risk**: Defuzzified crisp risk scores for business decisions
- **Executive Panels**: Human-readable risk interpretations ("Mission Risk: High")
- **Time Series Comparison**: Side-by-side APT risk evolution

### **Dashboard Generation**
```bash
# Generate all fuzzy dashboards
make fuzzy-dashboards

# Generate combined overview
make all-dashboards
```

## Results Interpretation

### **Fuzzy Membership Values**

#### **Low Risk (Green Line)**
- **Range**: 0.0 - 0.4
- **Interpretation**: Minimal threat indicators, normal operations
- **Action**: Continue monitoring, no immediate action required

#### **Medium Risk (Yellow Line)**
- **Range**: 0.3 - 0.7  
- **Interpretation**: Moderate threat activity, increased vigilance needed
- **Action**: Enhanced monitoring, prepare response procedures

#### **High Risk (Red Line)**
- **Range**: 0.6 - 1.0
- **Interpretation**: Severe threat patterns, immediate attention required
- **Action**: Activate incident response, implement countermeasures

### **Mission-Level Risk Assessment**

#### **Defuzzified Risk Scores**
- **Calculation**: Centroid defuzzification of fuzzy memberships
- **Range**: 0.0 (No Risk) to 1.0 (Maximum Risk)
- **Business Value**: Single crisp number for executive decision-making

#### **Risk Thresholds**
- **0.0 - 0.3**: **LOW** - Normal operations, routine monitoring
- **0.3 - 0.6**: **MEDIUM** - Elevated threat, enhanced procedures
- **0.6 - 1.0**: **HIGH** - Critical threat, immediate response required

## 🧪 ANFIS Adaptive Learning Demonstration

### **Learning Progression Results**

The ANFIS demonstration showcases remarkable adaptive learning capabilities:

#### **Scenario Progression**
1. **Initial State**: Baseline fuzzy parameters, minimal evidence
2. **Escalation**: Progressive evidence submission (2 → 6 → 15 nodes)
3. **Adaptation**: Real-time parameter adjustment and learning
4. **Optimization**: Improved threat detection and reduced false positives

#### **Key Learning Metrics**
- **Evidence Propagation**: 172x → 57x ratio (more focused learning)
- **Network Response**: 344 nodes responding to evidence patterns
- **High-Risk Detection**: 0 → 15 critical threats identified
- **Adaptive Efficiency**: Self-tuning fuzzy rule optimization

#### **Business Benefits**
- **Reduced False Positives**: Learns optimal detection thresholds
- **Threat Signature Evolution**: Adapts to new attack patterns
- **Contextual Awareness**: Adjusts to organizational threat landscape
- **Continuous Improvement**: Performance enhancement through operational feedback

### **Running ANFIS Demo**
```bash
python demo_anfis_learning.py
```

## 🔄 System Management

### **Complete System Reset**
```bash
make fresh-start
```
Stops services → Cleans files → Downloads APTs → Generates BNs → Starts services → Creates dashboards

### **Service Management**
```bash
# Check service status
make status

# Start all services (assumes files exist)
make start

# Stop all services
make stop-services

# Restart services
make restart

# Complete reset (stops services, cleans everything)
make reset
```

## 📋 Evidence Node Naming

Evidence nodes in the Fuzzy Bayesian Networks follow MITRE ATT&CK technique naming:

```
# MITRE Technique Examples
T1059.001                    # PowerShell execution
T1566.001                    # Spearphishing attachment

# Attack Action Examples  
PowerShell_attack_action_0d573bcd
Spearphishing_Attachment_attack_action_8196f7e1
```

**Important**: Use exact node names from `/nodes` API endpoint when submitting evidence.

## System Architecture

### Technology Stack
- Fuzzy Logic Engine: `fuzzy_bn.py` with triangular membership functions
- ANFIS Learning: Adaptive parameter optimization
- Flask API: RESTful evidence submission and query endpoints
- Prometheus: Time-series metrics storage and querying
- Grafana: Real-time dashboard visualization
- PySmile: Bayesian Network inference engine
- **Prometheus**: Time-series metrics storage and querying
- **Grafana**: Real-time dashboard visualization
- **PySmile**: Bayesian Network inference engine

### **Data Flow**
1. **Evidence Input** → Linguistic/Fuzzy evidence via API
2. **Fuzzy Processing** → Convert to membership degrees
3. **BN Inference** → Probabilistic reasoning with fuzzy integration
4. **Metrics Export** → Prometheus time-series storage
5. **Dashboard Visualization** → Real-time Grafana displays

## 📚 Final Exam Deliverables

**Fuzzy Bayesian Network Implementation**
**ANFIS Adaptive Learning Demonstration**
**Linguistic Evidence Processing**
**Mission-Level Risk Assessment**
**Real-time Dashboard Visualization**
**Comprehensive Documentation**

---

**For detailed usage examples and step-by-step instructions, see [HOWTO.md](HOWTO.md)**

## Manual Workflow

If you prefer manual steps, use these:

### **Dashboard Management**
```bash
# Generate fuzzy dashboards for all APTs
make fuzzy-dashboards

# Generate combined overview dashboard
make all-dashboards

# Clean existing dashboards
make clean-dashboards
```

### **Download APT JSON Files**
### Download APT JSON Files

```
make get
```

Stores APT JSONs in:

```
inputs/
```

### Generate BN Files

From downloaded JSONs:

```
make generate
```

Generates `.xdsl` files in:

```
xdsl_files/
```

### Run Prometheus

```
make run-prometheus
```

Prometheus UI:

[http://localhost:9090](http://localhost:9090)

### Run BN Flask Webservice

Starts the BN inference server:

```
make run-flask
```

Service runs at:

[http://localhost:8000](http://localhost:8000)

### Run Grafana

Start via Homebrew:

```
make run-grafana
```

Grafana UI:

[http://localhost:3000](http://localhost:3000)

(Default login: admin / admin)

### Generate Dashboards

Creates and uploads dashboards to Grafana:

```
make dashboards
```

## API Usage

### List All Nodes

See all evidence nodes for every APT:

```
curl http://localhost:8000/nodes | jq
```

Example:

```
{
  "BlackBastaRansomware": [
    "Phishing_Spearphishing_Attachm_attack_action_a3679838",
    "User_Execution_Malicious_File_attack_action_e5715d9b",
    ...
  ],
  "CobaltKittyCampaign": [
    "Spearphishing_Attachment_attack_action_508bc600",
    ...
  ]
}
```

### Get Current Beliefs

Retrieve all node probabilities:

```
curl http://localhost:8000/inference | jq
```

Example partial output:

```
{
  "BlackBastaRansomware": {
    "BlackBastaRansomwareOccurred": [0.5, 0.5],
    "Phishing_Spearphishing_Attachm_attack_action_a3679838": [0.5, 0.5],
    ...
  }
}
```

Each value is:

```
[ P(False), P(True) ]
```

### Submit Evidence

Update beliefs in the BN:

```
curl -X POST http://localhost:8000/evidence \
  -H "Content-Type: application/json" \
  -d '{"evidence": [
    "Phishing_Spearphishing_Attachm_attack_action_a3679838",
    "User_Execution_Malicious_File_attack_action_e5715d9b"
  ]}'
```

## Inference Log Feature

This project logs belief updates each time new evidence is submitted. After any call to the `/evidence` endpoint, the current belief state of all nodes in all loaded Bayesian Networks is captured and stored.

### Where the Logs Are Stored

* Logs are saved as JSON snapshots in:

```
logs/inference_log.json
```

Each snapshot includes:

* Timestamp of when the evidence was submitted
* Belief values (true probabilities) for every node in each Bayesian Network

Example log file contents:

```json
[
  {
    "timestamp": "2025-07-10 21:45:30",
    "beliefs": {
      "BlackBastaRansomware": {
        "T1059.001": 0.92,
        "T1105": 0.15
      }
    }
  }
]
```

### Accessing the Logs via API

You can retrieve the entire inference history with:

```
curl http://localhost:8000/log
```

This returns the full log as JSON for analysis or debugging.

## Example Workflow

```
# 1. Check beliefs
curl http://localhost:8000/inference | jq '.BlackBastaRansomware'

# 2. Submit evidence
curl -X POST http://localhost:8000/evidence \
  -H "Content-Type: application/json" \
  -d '{"evidence": ["Phishing_Spearphishing_Attachm_attack_action_a3679838"]}'

# 3. Re-check beliefs
curl http://localhost:8000/inference | jq '.BlackBastaRansomware'

# 4. View log of all inferences
curl http://localhost:8000/log | jq
```

## Dashboard Thresholds

In Grafana:

* Green → below 51%
* Yellow → 51% to 79%
* Red → 80% and above

## 🧹 Granular Cleaning Options

### Selective Cleaning
```bash
# Clean only logs
make clean-logs

# Clean only generated BN files
make clean-bn

# Clean only downloaded inputs
make clean-inputs

# Clean only generated dashboards
make clean-dashboards

# Clean existing Grafana dashboards (prevents duplicates)
make clean-grafana-dashboards
```

### Combined Cleaning
```bash
# Standard clean (logs + BNs + dashboards, keeps inputs)
make clean

# Full clean (everything including inputs)
make clean-full
```

## 🧪 Evidence Testing Example

### CobaltKittyCampaign Test Case

1. **Clear existing evidence and check baseline:**
   ```bash
   curl -X POST http://localhost:8000/evidence -H "Content-Type: application/json" -d '{"evidence": []}'
   curl -s http://localhost:8000/inference | jq '.CobaltKittyCampaign'
   ```
   
   Expected baseline: `CobaltKittyCampaignOccurred: ~10%`

2. **Submit initial evidence:**
   ```bash
   curl -X POST http://localhost:8000/evidence -H "Content-Type: application/json" -d '{
     "evidence": ["Spearphishing_Link_attack_action_7e43c3eb", "PowerShell_attack_action_d3d7d621"]
   }'
   ```
   
   Expected result: `CobaltKittyCampaignOccurred: ~47%`

3. **Add more evidence:**
   ```bash
   curl -X POST http://localhost:8000/evidence -H "Content-Type: application/json" -d '{
     "evidence": [
       "Spearphishing_Link_attack_action_7e43c3eb",
       "PowerShell_attack_action_d3d7d621",
       "Scheduled_Task_attack_action_217d8b41"
     ]
   }'
   ```
   
   Expected result: `CobaltKittyCampaignOccurred: ~77%`

### Dynamic Model Selection in Action

The evidence propagation demonstrates our dynamic BN models:
- **Evidence nodes**: Set to 100% (direct observation)
- **Correlated nodes**: Increase significantly (e.g., Spearphishing_Attachment: 17% → 85%)
- **Root campaign node**: Progressive increase with accumulated evidence
- **Operator nodes**: Show realistic influence propagation

## Logging and Troubleshooting

### Structured Logging System

Our system uses comprehensive structured logging with timestamps and severity levels. All logs are stored in the `logs/` directory:

```bash
logs/
├── bn_service.log        # Flask web service operations
├── bn_generator.log      # BN generation with model selection details
├── apt_downloader.log    # APT JSON download process
├── flask.log            # Flask application server logs
├── generate_bn.log      # BN generation output (legacy)
├── prometheus.log       # Prometheus service logs
├── grafana.log         # Grafana service logs
└── inference_log.json  # BN inference history snapshots
```

### Common Issues and Solutions

#### **BN Generation Issues**
```bash
# Check detailed generation logs with model selection
tail -f logs/bn_generator.log

# Check legacy generation output
tail -f logs/generate_bn.log
```

#### **Service Connection Issues**
```bash
# Check Flask web service logs
tail -f logs/bn_service.log

# Check all service status
make status
```

#### **Dashboard Issues**
```bash
# Check dashboard generation logs
tail -f logs/dashboards.log

# Clean and regenerate dashboards
make clean-grafana-dashboards
make dashboards
```

#### **APT Download Issues**
```bash
# Check APT download logs
tail -f logs/apt_downloader.log

# Re-download APT files
make clean-inputs
make get
```

#### **Grafana Service Issues**
```bash
# Ensure Homebrew Grafana service is running
brew services start grafana

# Check Grafana logs
tail -f logs/grafana.log
```

#### **Python Environment Issues**
```bash
# Confirm correct environment and pysmile
conda activate midterm_env
python -c "import pysmile; print('[SUCCESS] pysmile working')"
```

### Log Analysis Tips

- **Real-time monitoring**: Use `tail -f logs/<logfile>` to watch logs in real-time
- **Error filtering**: Use `grep ERROR logs/*.log` to find all errors
- **Model selection tracking**: Check `logs/bn_generator.log` for detailed model selection decisions
- **Service health**: Use `make status` for quick service overview

Enjoy your Bayesian monitoring stack!
