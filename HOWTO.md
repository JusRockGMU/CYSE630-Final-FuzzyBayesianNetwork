# HOWTO: Fuzzy Bayesian Network System Usage Guide

**CYSE 630 Final Exam - Step-by-Step Usage Instructions**

This guide provides detailed step-by-step instructions for using the Fuzzy Bayesian Network (FBN) system for cybersecurity risk assessment, including evidence submission, dashboard interpretation, and ANFIS adaptive learning demonstration.

## Getting Started

### Step 1: System Setup and Launch

1. **Activate the Python environment**:
   ```bash
   conda activate midterm_env
   ```

2. **Launch the complete FBN system**:
   ```bash
   make start-fbn
   ```
   
   This command will:
   - Download 39 APT attack flow JSONs
   - Generate Bayesian Networks (.xdsl files)
   - Start Prometheus (port 9090)
   - Start FBN Flask service (port 8000)
   - Start Grafana (port 3000)
   - Create fuzzy dashboards with mission-level risk assessment

3. **Verify system is running**:
   ```bash
   make status
   ```

### Step 2: Access the Dashboards

1. **Open Grafana**: Navigate to http://localhost:3000
   - Username: `admin`
   - Password: `admin`

2. **View Available Dashboards**:
   - **Individual APT Dashboards**: "Fuzzy APT [APT_Name]" - Shows fuzzy memberships for every node in that APT
   - **Combined Overview**: "APT Fuzzy Membership Dashboard" - Shows all APTs with mission-level risk assessment

## Understanding Dashboard Visualizations

### Fuzzy Membership Time Series

Each dashboard shows three colored lines representing fuzzy membership degrees:

- **🟢 Green Line (Low Risk)**: Values 0.0-0.4
  - **Meaning**: Minimal threat indicators, normal operations
  - **Action**: Continue monitoring, no immediate action required

- **🟡 Yellow Line (Medium Risk)**: Values 0.3-0.7
  - **Meaning**: Moderate threat activity, increased vigilance needed
  - **Action**: Enhanced monitoring, prepare response procedures

- **🔴 Red Line (High Risk)**: Values 0.6-1.0
  - **Meaning**: Severe threat patterns, immediate attention required
  - **Action**: Activate incident response, implement countermeasures

### Mission-Level Risk Panels

The combined dashboard includes **defuzzified risk score panels** showing:
- **Single crisp number** (0.0-1.0) for executive decision-making
- **Risk level interpretation**: LOW/MEDIUM/HIGH
- **Business-friendly language**: "Mission Risk: High"

## Evidence Submission Examples

### Example 1: Linguistic Evidence Submission

Submit executive-level linguistic evidence:

```bash
curl -X POST http://localhost:8000/report \
  -H "Content-Type: application/json" \
  -d '{"evidence": {
    "T1059.001": "severe",
    "PowerShell_attack_action_0d573bcd": "likely",
    "Spearphishing_Attachment_attack_action_8196f7e1": "high"
  }}'
```

**Expected Response**:
```json
{
  "message": "Evidence processed successfully",
  "evidence_count": 3,
  "fuzzy_updates": "completed"
}
```

**What Happens**:
1. Linguistic terms ("severe", "likely", "high") are converted to fuzzy memberships
2. Bayesian Network inference propagates evidence through the network
3. Fuzzy membership metrics are updated for all affected nodes
4. Dashboards automatically refresh with new data

### Example 2: Direct Fuzzy Evidence Submission

Submit precise fuzzy membership values:

```bash
curl -X POST http://localhost:8000/fuzzy-evidence \
  -H "Content-Type: application/json" \
  -d '{"evidence": {
    "T1059.001": {"low": 0.1, "medium": 0.2, "high": 0.7},
    "T1566.001": {"low": 0.3, "medium": 0.4, "high": 0.3}
  }}'
```

**Expected Response**:
```json
{
  "message": "Fuzzy evidence processed successfully",
  "nodes_updated": 2,
  "propagation_complete": true
}
```

### Example 3: Checking System State

Query current system state:

```bash
# Get all available nodes
curl http://localhost:8000/nodes

# Get current inference results
curl http://localhost:8000/inference

# Get Prometheus metrics
curl http://localhost:8000/metrics | grep fuzzy_membership
```

## 🧪 ANFIS Adaptive Learning Demonstration

### Step 1: Run the ANFIS Learning Demo

```bash
python demo_anfis_learning.py
```

### Step 2: Interpret Learning Results

The demo will show progressive learning through 4 scenarios:

#### **Scenario 1: Initial Baseline**
- **Evidence Nodes**: 2
- **High-Risk Nodes**: 0
- **Interpretation**: System baseline, minimal threat activity

#### **Scenario 2: Escalation Detection**
- **Evidence Nodes**: 6
- **High-Risk Nodes**: 5
- **Interpretation**: System detects escalating threat patterns

#### **Scenario 3: Advanced Persistent Threat**
- **Evidence Nodes**: 15
- **High-Risk Nodes**: 12
- **Interpretation**: Full APT campaign detected, widespread impact

#### **Scenario 4: Adaptive Optimization**
- **Evidence Nodes**: 15
- **High-Risk Nodes**: 15
- **Interpretation**: System has learned optimal detection parameters

### Step 3: Observe Learning Benefits

Key learning indicators:
- **Propagation Efficiency**: 172x → 57x ratio (more focused learning)
- **Network Response**: 344 nodes responding to evidence patterns
- **Threat Detection**: Progressive improvement in identifying critical threats
- **False Positive Reduction**: More accurate risk assessment over time

## Real-Time Dashboard Monitoring

### Step 1: Submit Evidence and Watch Dashboards

1. **Open multiple browser tabs**:
   - Grafana dashboard: http://localhost:3000
   - Terminal for evidence submission

2. **Submit evidence and observe real-time updates**:
   ```bash
   # Submit evidence
   curl -X POST http://localhost:8000/report \
     -H "Content-Type: application/json" \
     -d '{"evidence": {"T1059.001": "severe"}}'
   
   # Watch dashboard update within 5 seconds
   ```

3. **Observe the changes**:
   - **Time series lines** will show new data points
   - **Risk levels** will adjust based on evidence
   - **Mission-level panels** will update defuzzified scores

### Step 2: Multi-APT Evidence Submission

Submit evidence affecting multiple APTs:

```bash
curl -X POST http://localhost:8000/report \
  -H "Content-Type: application/json" \
  -d '{"evidence": {
    "T1059.001": "high",
    "T1566.001": "likely", 
    "T1055": "severe",
    "T1003": "moderate"
  }}'
```

**Expected Dashboard Behavior**:
- Multiple APT dashboards will show updates
- Combined dashboard will reflect changes across APTs
- Mission-level risk scores will adjust accordingly

## Business Intelligence Use Cases

### Executive Briefing Scenario

**Situation**: Executive asks "What's our current cyber risk posture?"

**Steps**:
1. Open the **Combined APT Dashboard**
2. Look at **Mission-Level Risk panels**
3. Identify APTs with **HIGH** defuzzified risk scores
4. Provide executive summary:

**Example Response**:
> "Current mission risk is **MEDIUM** (0.45/1.0). We have elevated threat activity in 3 APT campaigns, with BlackBasta showing **HIGH** risk (0.72) requiring immediate attention. Recommend activating enhanced monitoring protocols."

### Incident Response Scenario

**Situation**: Security team detects suspicious PowerShell activity

**Steps**:
1. Submit linguistic evidence:
   ```bash
   curl -X POST http://localhost:8000/report \
     -H "Content-Type: application/json" \
     -d '{"evidence": {"T1059.001": "severe"}}'
   ```

2. Check affected APTs:
   ```bash
   curl http://localhost:8000/inference | jq '.[] | select(.["T1059.001"] > 0.7)'
   ```

3. Monitor dashboard for propagation effects
4. Assess mission-level impact from defuzzified risk scores

## Troubleshooting

### Dashboard Not Updating

1. **Check service status**:
   ```bash
   make status
   ```

2. **Restart services if needed**:
   ```bash
   make restart
   ```

3. **Verify evidence submission**:
   ```bash
   curl http://localhost:8000/metrics | grep fuzzy_membership | head -10
   ```

### Missing APT Dashboards

1. **Regenerate dashboards**:
   ```bash
   make fuzzy-dashboards
   ```

2. **Check Grafana dashboard list**:
   - Navigate to http://localhost:3000
   - Click "Dashboards" → "Browse"
   - Look for "Fuzzy APT" dashboards

### System Reset

If you encounter issues, perform a complete system reset:

```bash
make fresh-start
```

This will clean everything and rebuild the entire system from scratch.

## 📚 Advanced Usage

### Custom Evidence Patterns

Create complex evidence scenarios:

```bash
# Simulate coordinated attack
curl -X POST http://localhost:8000/report \
  -H "Content-Type: application/json" \
  -d '{"evidence": {
    "T1566.001": "high",      # Spearphishing
    "T1059.001": "severe",    # PowerShell execution  
    "T1055": "likely",        # Process injection
    "T1003": "moderate",      # Credential dumping
    "T1083": "high"           # File discovery
  }}'
```

### Monitoring Specific APTs

Focus on particular APT campaigns:

```bash
# Get nodes for specific APT
curl "http://localhost:8000/nodes?apt=BlackBastaRansomware"

# Submit targeted evidence
curl -X POST http://localhost:8000/report \
  -H "Content-Type: application/json" \
  -d '{"evidence": {"BlackBastaRansomware_specific_node": "severe"}}'
```

## 🎓 Final Exam Demonstration Checklist

Use this checklist to demonstrate all required FBN capabilities:

- [ ] **System Launch**: `make start-fbn` - Complete FBN system startup
- [ ] **Dashboard Access**: Navigate to Grafana and show fuzzy dashboards
- [ ] **Linguistic Evidence**: Submit executive-level linguistic evidence
- [ ] **Real-time Updates**: Show dashboard updating with submitted evidence
- [ ] **Fuzzy Memberships**: Explain Low/Medium/High risk interpretations
- [ ] **Mission-Level Risk**: Show defuzzified risk scores for business decisions
- [ ] **ANFIS Learning**: Run `python demo_anfis_learning.py` and explain results
- [ ] **Multi-APT Coverage**: Show evidence propagation across multiple APTs
- [ ] **API Endpoints**: Demonstrate `/nodes`, `/inference`, `/metrics` endpoints
- [ ] **Business Intelligence**: Provide executive-level risk assessment

---

**This completes the comprehensive HOWTO guide for the Fuzzy Bayesian Network system. All final exam requirements are covered with step-by-step instructions and practical examples.**
