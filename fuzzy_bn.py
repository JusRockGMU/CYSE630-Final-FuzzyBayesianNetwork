#!/usr/bin/env python3
"""
Fuzzy Bayesian Network (FBN) Implementation
CYSE 630 Final Exam Project

This module implements a Fuzzy Bayesian Network that combines fuzzy logic with
probabilistic reasoning for cybersecurity risk assessment. It handles linguistic
uncertainty from executive-level reports and provides adaptive inference capabilities.

Key Features:
- Linguistic variables (Low, Medium, High)
- Fuzzy membership functions
- Fuzzy-to-crisp conversion
- ANFIS-style adaptive learning
- Integration with existing BN infrastructure

Author: CYSE 630 Final Project
Date: 2025
"""

import numpy as np
import logging
import json
from typing import Dict, List, Tuple, Union, Any
from dataclasses import dataclass
from enum import Enum

# Configure logging
logger = logging.getLogger('FuzzyBN')

class LinguisticTerm(Enum):
    """Enumeration of supported linguistic terms"""
    LOW = "low"
    MEDIUM = "medium" 
    HIGH = "high"
    RARE = "rare"
    LIKELY = "likely"
    SEVERE = "severe"
    MODERATE = "moderate"
    UNLIKELY = "unlikely"
    POSSIBLE = "possible"

@dataclass
class FuzzySet:
    """Represents a fuzzy set with membership function parameters"""
    name: str
    center: float
    width: float
    membership_type: str = "triangular"
    
    def membership(self, x: float) -> float:
        """Calculate membership degree for input value x"""
        if self.membership_type == "triangular":
            return max(0, 1 - abs(x - self.center) / self.width)
        elif self.membership_type == "gaussian":
            return np.exp(-0.5 * ((x - self.center) / self.width) ** 2)
        else:
            raise ValueError(f"Unsupported membership type: {self.membership_type}")

class FuzzyVariable:
    """Represents a fuzzy variable with multiple linguistic terms"""
    
    def __init__(self, name: str, universe_range: Tuple[float, float] = (0.0, 1.0)):
        self.name = name
        self.universe_min, self.universe_max = universe_range
        self.fuzzy_sets: Dict[str, FuzzySet] = {}
        self._setup_default_sets()
    
    def _setup_default_sets(self):
        """Setup default fuzzy sets for cybersecurity risk assessment"""
        # Standard Low-Medium-High fuzzy sets
        self.fuzzy_sets["low"] = FuzzySet("low", 0.2, 0.3, "triangular")
        self.fuzzy_sets["medium"] = FuzzySet("medium", 0.5, 0.3, "triangular") 
        self.fuzzy_sets["high"] = FuzzySet("high", 0.8, 0.3, "triangular")
        
        # Synonyms for flexibility
        self.fuzzy_sets["rare"] = self.fuzzy_sets["low"]
        self.fuzzy_sets["unlikely"] = self.fuzzy_sets["low"]
        self.fuzzy_sets["moderate"] = self.fuzzy_sets["medium"]
        self.fuzzy_sets["possible"] = self.fuzzy_sets["medium"]
        self.fuzzy_sets["likely"] = self.fuzzy_sets["high"]
        self.fuzzy_sets["severe"] = self.fuzzy_sets["high"]
    
    def add_fuzzy_set(self, name: str, center: float, width: float, membership_type: str = "triangular"):
        """Add a custom fuzzy set"""
        self.fuzzy_sets[name] = FuzzySet(name, center, width, membership_type)
    
    def fuzzify(self, crisp_value: float) -> Dict[str, float]:
        """Convert crisp value to fuzzy membership degrees"""
        memberships = {}
        for term, fuzzy_set in self.fuzzy_sets.items():
            if term not in ["rare", "unlikely", "moderate", "possible", "likely", "severe"]:  # Skip synonyms
                memberships[term] = fuzzy_set.membership(crisp_value)
        return memberships
    
    def defuzzify(self, fuzzy_values: Dict[str, float], method: str = "centroid") -> float:
        """Convert fuzzy values back to crisp value"""
        if method == "centroid":
            numerator = 0.0
            denominator = 0.0
            
            for term, membership in fuzzy_values.items():
                if term in self.fuzzy_sets and membership > 0:
                    center = self.fuzzy_sets[term].center
                    numerator += membership * center
                    denominator += membership
            
            return numerator / denominator if denominator > 0 else 0.5
        
        elif method == "maximum":
            max_membership = max(fuzzy_values.values())
            max_terms = [term for term, membership in fuzzy_values.items() 
                        if membership == max_membership]
            return self.fuzzy_sets[max_terms[0]].center
        
        else:
            raise ValueError(f"Unsupported defuzzification method: {method}")

class FuzzyBayesianNetwork:
    """Main FBN class that integrates fuzzy logic with Bayesian Networks"""
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.fuzzy_variables: Dict[str, FuzzyVariable] = {}
        self.linguistic_mappings: Dict[str, str] = {}
        self.evidence_history: List[Dict] = []
        self.adaptive_weights: Dict[str, float] = {}
        
        # Initialize default fuzzy variables
        self._setup_default_variables()
        
        logger.info("Fuzzy Bayesian Network initialized")
    
    def _setup_default_variables(self):
        """Setup default fuzzy variables for cybersecurity assessment"""
        # Risk level variable
        self.fuzzy_variables["risk"] = FuzzyVariable("risk", (0.0, 1.0))
        
        # Confidence level variable  
        self.fuzzy_variables["confidence"] = FuzzyVariable("confidence", (0.0, 1.0))
        
        # Severity variable
        self.fuzzy_variables["severity"] = FuzzyVariable("severity", (0.0, 1.0))
        
        # Attack likelihood variable
        self.fuzzy_variables["likelihood"] = FuzzyVariable("likelihood", (0.0, 1.0))
    
    def add_fuzzy_variable(self, name: str, universe_range: Tuple[float, float] = (0.0, 1.0)):
        """Add a new fuzzy variable to the network"""
        self.fuzzy_variables[name] = FuzzyVariable(name, universe_range)
        logger.info(f"Added fuzzy variable: {name}")
    
    def linguistic_to_fuzzy(self, linguistic_evidence: Dict[str, str]) -> Dict[str, Dict[str, float]]:
        """Convert linguistic evidence to fuzzy membership values"""
        fuzzy_evidence = {}
        
        for node_name, linguistic_term in linguistic_evidence.items():
            # Normalize linguistic term
            term = linguistic_term.lower().strip()
            
            # Determine appropriate fuzzy variable (default to 'risk')
            var_name = self._map_node_to_variable(node_name)
            
            if var_name in self.fuzzy_variables:
                fuzzy_var = self.fuzzy_variables[var_name]
                
                # Convert linguistic term to fuzzy membership
                if term in fuzzy_var.fuzzy_sets:
                    # Create fuzzy values with full membership for the specified term
                    fuzzy_values = {"low": 0.0, "medium": 0.0, "high": 0.0}
                    
                    # Map synonyms to primary terms
                    primary_term = self._map_to_primary_term(term)
                    fuzzy_values[primary_term] = 1.0
                    
                    fuzzy_evidence[node_name] = fuzzy_values
                else:
                    logger.warning(f"Unknown linguistic term '{term}' for node '{node_name}'")
                    # Default to medium uncertainty
                    fuzzy_evidence[node_name] = {"low": 0.0, "medium": 1.0, "high": 0.0}
            else:
                logger.warning(f"No fuzzy variable found for node '{node_name}'")
        
        return fuzzy_evidence
    
    def _map_node_to_variable(self, node_name: str) -> str:
        """Map node name to appropriate fuzzy variable"""
        # Simple heuristic mapping - can be enhanced
        node_lower = node_name.lower()
        
        if any(term in node_lower for term in ["confidence", "certain", "trust"]):
            return "confidence"
        elif any(term in node_lower for term in ["severity", "impact", "damage"]):
            return "severity"  
        elif any(term in node_lower for term in ["likelihood", "probable", "chance"]):
            return "likelihood"
        else:
            return "risk"  # Default
    
    def _map_to_primary_term(self, term: str) -> str:
        """Map synonym terms to primary fuzzy terms"""
        term = term.lower()
        
        if term in ["rare", "unlikely"]:
            return "low"
        elif term in ["moderate", "possible"]:
            return "medium"
        elif term in ["likely", "severe"]:
            return "high"
        else:
            return term  # Assume it's already a primary term
    
    def fuzzy_to_crisp(self, fuzzy_evidence: Dict[str, Dict[str, float]]) -> Dict[str, float]:
        """Convert fuzzy evidence to crisp probabilities for BN integration"""
        crisp_evidence = {}
        
        for node_name, fuzzy_values in fuzzy_evidence.items():
            var_name = self._map_node_to_variable(node_name)
            
            if var_name in self.fuzzy_variables:
                fuzzy_var = self.fuzzy_variables[var_name]
                crisp_value = fuzzy_var.defuzzify(fuzzy_values)
                crisp_evidence[node_name] = crisp_value
            else:
                # Fallback: simple weighted average
                total_weight = sum(fuzzy_values.values())
                if total_weight > 0:
                    weighted_sum = (fuzzy_values.get("low", 0) * 0.2 + 
                                  fuzzy_values.get("medium", 0) * 0.5 + 
                                  fuzzy_values.get("high", 0) * 0.8)
                    crisp_evidence[node_name] = weighted_sum / total_weight
                else:
                    crisp_evidence[node_name] = 0.5  # Neutral
        
        return crisp_evidence
    
    def adaptive_learning(self, evidence: Dict[str, Any], feedback: Dict[str, float] = None):
        """ANFIS-style adaptive learning to adjust fuzzy parameters"""
        if feedback is None:
            return
        
        # Simple adaptive weight adjustment
        for node_name, actual_outcome in feedback.items():
            if node_name in self.adaptive_weights:
                # Update weights based on prediction error
                predicted = self.adaptive_weights.get(node_name, 0.5)
                error = actual_outcome - predicted
                learning_rate = 0.1
                
                self.adaptive_weights[node_name] += learning_rate * error
                self.adaptive_weights[node_name] = max(0.0, min(1.0, self.adaptive_weights[node_name]))
            else:
                self.adaptive_weights[node_name] = actual_outcome
        
        logger.info(f"Updated adaptive weights: {self.adaptive_weights}")
    
    def process_linguistic_evidence(self, linguistic_evidence: Dict[str, str]) -> Dict[str, float]:
        """Complete pipeline: linguistic -> fuzzy -> crisp"""
        # Store evidence for history
        self.evidence_history.append({
            "timestamp": np.datetime64('now').astype(str),
            "linguistic_evidence": linguistic_evidence
        })
        
        # Convert linguistic to fuzzy
        fuzzy_evidence = self.linguistic_to_fuzzy(linguistic_evidence)
        
        # Convert fuzzy to crisp for BN integration
        crisp_evidence = self.fuzzy_to_crisp(fuzzy_evidence)
        
        logger.info(f"Processed linguistic evidence: {linguistic_evidence}")
        logger.info(f"Generated crisp evidence: {crisp_evidence}")
        
        return crisp_evidence
    
    def get_fuzzy_interpretation(self, crisp_values: Dict[str, float]) -> Dict[str, Dict[str, float]]:
        """Convert crisp BN results back to fuzzy interpretations"""
        fuzzy_interpretations = {}
        
        for node_name, crisp_value in crisp_values.items():
            var_name = self._map_node_to_variable(node_name)
            
            if var_name in self.fuzzy_variables:
                fuzzy_var = self.fuzzy_variables[var_name]
                fuzzy_memberships = fuzzy_var.fuzzify(crisp_value)
                fuzzy_interpretations[node_name] = fuzzy_memberships
            else:
                # Simple fallback interpretation
                if crisp_value < 0.33:
                    fuzzy_interpretations[node_name] = {"low": 1.0, "medium": 0.0, "high": 0.0}
                elif crisp_value < 0.67:
                    fuzzy_interpretations[node_name] = {"low": 0.0, "medium": 1.0, "high": 0.0}
                else:
                    fuzzy_interpretations[node_name] = {"low": 0.0, "medium": 0.0, "high": 1.0}
        
        return fuzzy_interpretations
    
    def get_linguistic_summary(self, fuzzy_interpretations: Dict[str, Dict[str, float]]) -> Dict[str, str]:
        """Generate human-readable linguistic summaries"""
        summaries = {}
        
        for node_name, memberships in fuzzy_interpretations.items():
            if not memberships:  # Skip empty memberships
                summaries[node_name] = "Unknown"
                continue
                
            # Find the term with highest membership
            max_term = max(memberships.items(), key=lambda x: x[1])
            term, confidence = max_term
            
            # Add confidence qualifier if membership is not very high
            if confidence > 0.8:
                summaries[node_name] = term.capitalize()
            elif confidence > 0.5:
                summaries[node_name] = f"Moderately {term}"
            else:
                summaries[node_name] = f"Somewhat {term}"
        
        return summaries
    
    def export_config(self) -> Dict[str, Any]:
        """Export current FBN configuration"""
        config = {
            "fuzzy_variables": {},
            "adaptive_weights": self.adaptive_weights,
            "evidence_history_count": len(self.evidence_history)
        }
        
        for var_name, fuzzy_var in self.fuzzy_variables.items():
            config["fuzzy_variables"][var_name] = {
                "universe_range": [fuzzy_var.universe_min, fuzzy_var.universe_max],
                "fuzzy_sets": {
                    name: {
                        "center": fs.center,
                        "width": fs.width,
                        "membership_type": fs.membership_type
                    }
                    for name, fs in fuzzy_var.fuzzy_sets.items()
                    if name in ["low", "medium", "high"]  # Only export primary terms
                }
            }
        
        return config

# Utility functions for integration with existing BN system

def create_default_fbn(config: Dict[str, Any] = None) -> FuzzyBayesianNetwork:
    """Create a default FBN instance with standard cybersecurity variables"""
    return FuzzyBayesianNetwork(config)

def validate_linguistic_evidence(evidence: Dict[str, str]) -> Tuple[bool, List[str]]:
    """Validate linguistic evidence format and terms"""
    errors = []
    
    if not isinstance(evidence, dict):
        errors.append("Evidence must be a dictionary")
        return False, errors
    
    valid_terms = {
        "low", "medium", "high", "rare", "likely", "severe", 
        "moderate", "unlikely", "possible"
    }
    
    for node_name, term in evidence.items():
        if not isinstance(term, str):
            errors.append(f"Term for node '{node_name}' must be a string")
        elif term.lower() not in valid_terms:
            errors.append(f"Invalid linguistic term '{term}' for node '{node_name}'")
    
    return len(errors) == 0, errors

if __name__ == "__main__":
    # Example usage and testing
    fbn = create_default_fbn()
    
    # Test linguistic evidence processing
    test_evidence = {
        "T1059.001": "high",
        "processDelay": "moderate",
        "malwareDetection": "likely"
    }
    
    print("Testing Fuzzy Bayesian Network:")
    print(f"Input: {test_evidence}")
    
    # Validate evidence
    is_valid, errors = validate_linguistic_evidence(test_evidence)
    if not is_valid:
        print(f"Validation errors: {errors}")
    else:
        # Process evidence
        crisp_evidence = fbn.process_linguistic_evidence(test_evidence)
        print(f"Crisp evidence: {crisp_evidence}")
        
        # Convert back to fuzzy for interpretation
        fuzzy_interp = fbn.get_fuzzy_interpretation(crisp_evidence)
        print(f"Fuzzy interpretation: {fuzzy_interp}")
        
        # Generate linguistic summary
        summary = fbn.get_linguistic_summary(fuzzy_interp)
        print(f"Linguistic summary: {summary}")
