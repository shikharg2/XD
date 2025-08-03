# Parse Threat CKG Module Documentation

## Overview

The `parse_threat_ckg.py` module provides comprehensive functionality for parsing threat intelligence knowledge graph dump files and extracting categorized threat data. It can process various file formats and automatically categorize nodes into three main categories: **Weaknesses**, **TTPs** (Tactics, Techniques, and Procedures), and **Mitigation Data**.

## Features

### 🔍 **Multi-Format Support**
- **JSON files** - Standard JSON format
- **Pickle files** - Binary Python pickle format  
- **Text files** - JSON lines or plain text
- **Knowledge Graph structures** - Nested graph data with nodes/edges

### 🎯 **Intelligent Categorization**
- **Weakness Detection**: CVE, CWE, vulnerabilities, security flaws
- **TTP Detection**: MITRE ATT&CK techniques, attack patterns, adversary behaviors
- **Mitigation Detection**: Security controls, countermeasures, defensive techniques

### 🛡️ **Robust Error Handling**
- Graceful handling of corrupted files
- Support for malformed data structures
- Comprehensive logging and debugging

### 📊 **Analytics and Export**
- Detailed statistics and distributions
- Multiple export formats (JSON, Pickle)
- Progress tracking for large datasets

## Installation

No additional dependencies required beyond Python standard library and the `requests` library (already in requirements.txt).

## Quick Start

### Basic Usage

```python
from src.parse_threat_ckg import parse_threat_ckg_dump

# Parse a dump file (any supported format)
result = parse_threat_ckg_dump('threat_data.dump')

# Access categorized data
weaknesses = result['weakness']
ttps = result['ttp']
mitigations = result['mitigation']

print(f"Found {len(weaknesses)} weaknesses")
print(f"Found {len(ttps)} TTPs") 
print(f"Found {len(mitigations)} mitigations")
```

### Advanced Usage

```python
from src.parse_threat_ckg import ThreatCKGParser

# Initialize parser with custom logging
parser = ThreatCKGParser(log_level=logging.DEBUG)

# Parse dump file
result = parser.parse_dump_file('threat_intelligence.dump')

# Get detailed statistics
stats = parser.get_statistics(result)
print(f"Total items: {stats['total_items']}")
print(f"Weakness distribution: {stats['weakness_percentage']}%")

# Export results
parser.export_categorized_data(result, 'output.json', format='json')
```

## API Reference

### ThreatCKGParser Class

#### Constructor
```python
ThreatCKGParser(log_level: int = logging.INFO)
```
- `log_level`: Logging level for parser output

#### Key Methods

##### `parse_dump_file(file_path: str) -> Dict[str, List[Dict]]`
Parse a dump file and return categorized data.

**Parameters:**
- `file_path`: Path to the dump file

**Returns:**
- Dictionary with keys: `'weakness'`, `'ttp'`, `'mitigation'`
- Each key contains a list of categorized nodes

##### `load_dump_file(file_path: str) -> Any`
Load data from various dump file formats.

**Supported Formats:**
- `.pickle`, `.pkl` - Python pickle files
- `.json` - JSON files
- `.txt`, `.dump` - Text files (JSON lines or plain text)

##### `categorize_node(node: Dict[str, Any]) -> Optional[str]`
Categorize a single knowledge graph node.

**Returns:**
- `'weakness'` - For vulnerabilities, CVEs, CWEs
- `'ttp'` - For attack techniques, tactics, procedures
- `'mitigation'` - For security controls, countermeasures
- `None` - If categorization is uncertain

##### `get_statistics(data: Dict[str, List[Dict]]) -> Dict[str, Any]`
Generate statistics about categorized data.

**Returns:**
```python
{
    'total_items': int,
    'weakness_count': int,
    'ttp_count': int, 
    'mitigation_count': int,
    'weakness_percentage': float,
    'ttp_percentage': float,
    'mitigation_percentage': float
}
```

##### `export_categorized_data(data: Dict, output_path: str, format: str = 'json') -> bool`
Export categorized data to file.

**Parameters:**
- `data`: Categorized data dictionary
- `output_path`: Output file path
- `format`: `'json'` or `'pickle'`

### Convenience Function

##### `parse_threat_ckg_dump(file_path: str, log_level: int = logging.INFO) -> Dict[str, List[Dict]]`
One-line function to parse a dump file with default settings.

## Categorization Logic

### Weakness Patterns
The parser identifies weaknesses using these patterns:
- **CVE IDs**: `CVE-YYYY-NNNN`
- **CWE IDs**: `CWE-NNN`
- **Keywords**: `vulnerability`, `weakness`, `security flaw`, `injection`, `overflow`

### TTP Patterns  
TTPs are identified by:
- **MITRE ATT&CK IDs**: `T1055`, `TA0001`
- **Attack keywords**: `technique`, `tactic`, `attack pattern`
- **Specific techniques**: `lateral movement`, `privilege escalation`, `persistence`

### Mitigation Patterns
Mitigations are detected via:
- **MITRE IDs**: `M1038`, `M1049`
- **Defense keywords**: `mitigation`, `countermeasure`, `protection`
- **Security controls**: `monitoring`, `detection`, `patch`, `configuration`

## Supported Data Structures

### Simple List Format
```json
[
  {
    "id": "T1055",
    "name": "Process Injection", 
    "type": "technique"
  },
  {
    "id": "CWE-79",
    "name": "XSS Vulnerability",
    "type": "weakness"
  }
]
```

### Knowledge Graph Format
```json
{
  "graph": {
    "nodes": [
      {"id": "T1055", "name": "Process Injection"},
      {"id": "M1038", "name": "Execution Prevention"}
    ],
    "edges": [
      {"source": "T1055", "target": "M1038", "relationship": "mitigated_by"}
    ]
  }
}
```

### Nested Structure Format
```json
{
  "nodes": [...],
  "vertices": [...],
  "entities": [...]
}
```

## Examples

### Example 1: Basic File Parsing
```python
# Parse a JSON dump file
result = parse_threat_ckg_dump('mitre_attack.json')

# Print summary
for category, items in result.items():
    print(f"{category.upper()}: {len(items)} items")
    
    # Show first item
    if items:
        first_item = items[0]
        name = first_item.get('name', 'Unknown')
        print(f"  Example: {name}")
```

### Example 2: Custom Processing
```python
parser = ThreatCKGParser()

# Load and parse
result = parser.parse_dump_file('threat_data.pickle')

# Process weaknesses
for weakness in result['weakness']:
    cwe_id = weakness.get('id', '')
    if cwe_id.startswith('CWE-'):
        print(f"Found CWE: {weakness.get('name', 'Unknown')}")

# Process TTPs by tactic
tactics = {}
for ttp in result['ttp']:
    tactic = ttp.get('tactic', 'Unknown')
    if tactic not in tactics:
        tactics[tactic] = []
    tactics[tactic].append(ttp)

for tactic, techniques in tactics.items():
    print(f"{tactic}: {len(techniques)} techniques")
```

### Example 3: Integration with RL System
```python
def prepare_training_data(dump_file):
    """Prepare threat data for RL training."""
    result = parse_threat_ckg_dump(dump_file)
    
    # Create attack scenarios from TTPs
    attack_scenarios = []
    for ttp in result['ttp']:
        scenario = {
            'technique_id': ttp.get('id'),
            'technique_name': ttp.get('name'),
            'description': ttp.get('description'),
            'tactics': ttp.get('tactics', [])
        }
        attack_scenarios.append(scenario)
    
    # Create defense strategies from mitigations
    defense_strategies = []
    for mitigation in result['mitigation']:
        strategy = {
            'mitigation_id': mitigation.get('id'),
            'mitigation_name': mitigation.get('name'),
            'description': mitigation.get('description'),
            'techniques': mitigation.get('techniques', [])
        }
        defense_strategies.append(strategy)
    
    return {
        'attack_scenarios': attack_scenarios,
        'defense_strategies': defense_strategies,
        'vulnerabilities': result['weakness']
    }
```

## Error Handling

The parser includes comprehensive error handling:

```python
try:
    result = parse_threat_ckg_dump('data.dump')
except FileNotFoundError:
    print("Dump file not found")
except Exception as e:
    print(f"Parsing error: {e}")
    # Parser returns empty categories on error
    result = {'weakness': [], 'ttp': [], 'mitigation': []}
```

## Performance Considerations

- **Large Files**: Progress is logged every 1000 nodes
- **Memory Usage**: Data is processed incrementally
- **File Formats**: Pickle files load fastest, JSON files are most portable

## Integration with Caldera Module

The parse_threat_ckg module can be used alongside the Caldera attack module:

```python
from src.caldera_attack_module import CalderaAttack
from src.parse_threat_ckg import parse_threat_ckg_dump

# Parse threat intelligence
threat_data = parse_threat_ckg_dump('mitre_attack.dump')

# Use TTPs with Caldera
caldera = CalderaAttack()
if caldera.authenticate():
    for ttp in threat_data['ttp']:
        technique_name = ttp.get('name', 'Unknown')
        print(f"Available technique for Caldera: {technique_name}")
```

## Command Line Usage

The module can be used directly from command line:

```bash
# Parse a dump file
python src/parse_threat_ckg.py threat_data.dump

# Output includes statistics and sample items
```

## Troubleshooting

### Common Issues

1. **Import Errors**: Ensure the src directory is in Python path
2. **File Format Errors**: Check that dump files are valid JSON/pickle
3. **Memory Issues**: Use smaller files or increase system memory
4. **Categorization Issues**: Check pattern matching logic for custom data

### Debug Mode

Enable debug logging for detailed output:

```python
import logging
parser = ThreatCKGParser(log_level=logging.DEBUG)
```

This module provides a robust foundation for parsing and categorizing threat intelligence data in your RL self-learning cybersecurity system.
