"""
Parse Threat CKG Module

This module provides functionality to parse threat intelligence knowledge graph
dump files and extract categorized data including Weaknesses, TTPs (Tactics, 
Techniques, and Procedures), and Mitigation Data.
"""

import json
import pickle
import re
import logging
from typing import Dict, List, Any, Optional, Union
from pathlib import Path


class ThreatCKGParser:
    """
    A class to parse threat intelligence knowledge graph dump files and
    extract categorized threat data.
    """
    
    def __init__(self, log_level: int = logging.INFO):
        """
        Initialize the ThreatCKGParser.
        
        Args:
            log_level (int): Logging level for the parser
        """
        # Set up logging
        logging.basicConfig(level=log_level)
        self.logger = logging.getLogger(__name__)
        
        # Initialize data containers
        self.weaknesses = []
        self.ttps = []
        self.mitigations = []
        
        # Define patterns and keywords for categorization
        self.weakness_patterns = [
            r'CWE-\d+',
            r'weakness',
            r'vulnerability',
            r'CVE-\d{4}-\d+',
            r'security.*flaw',
            r'buffer.*overflow',
            r'injection',
            r'cross.*site',
            r'authentication.*bypass'
        ]
        
        self.ttp_patterns = [
            r'T\d{4}',  # MITRE ATT&CK technique IDs
            r'TA\d{4}', # MITRE ATT&CK tactic IDs
            r'technique',
            r'tactic',
            r'procedure',
            r'attack.*pattern',
            r'lateral.*movement',
            r'privilege.*escalation',
            r'persistence',
            r'defense.*evasion',
            r'credential.*access',
            r'discovery',
            r'collection',
            r'exfiltration',
            r'command.*control',
            r'initial.*access',
            r'process.*injection',
            r'code.*injection',
            r'exploitation',
            r'adversary',
            r'attack',
            r'intrusion'
        ]
        
        self.mitigation_patterns = [
            r'M\d{4}',  # MITRE ATT&CK mitigation IDs
            r'mitigation',
            r'countermeasure',
            r'defense',
            r'protection',
            r'security.*control',
            r'patch',
            r'update',
            r'configuration',
            r'monitoring',
            r'detection'
        ]
    
    def load_dump_file(self, file_path: str) -> Any:
        """
        Load data from a dump file (supports pickle, json, and text formats).
        
        Args:
            file_path (str): Path to the dump file
            
        Returns:
            Any: Loaded data from the dump file
            
        Raises:
            FileNotFoundError: If the file doesn't exist
            Exception: If the file format is not supported or corrupted
        """
        file_path = Path(file_path)
        
        if not file_path.exists():
            raise FileNotFoundError(f"Dump file not found: {file_path}")
        
        self.logger.info(f"Loading dump file: {file_path}")
        
        try:
            # Try to load as pickle file first
            with open(file_path, 'rb') as f:
                data = pickle.load(f)
                self.logger.info("Successfully loaded pickle dump file")
                return data
        except (pickle.UnpicklingError, UnicodeDecodeError):
            self.logger.debug("Not a pickle file, trying JSON format")
            
            try:
                # Try to load as JSON file
                with open(file_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    self.logger.info("Successfully loaded JSON dump file")
                    return data
            except json.JSONDecodeError:
                self.logger.debug("Not a JSON file, treating as text file")
                
                try:
                    # Load as text file
                    with open(file_path, 'r', encoding='utf-8') as f:
                        content = f.read()
                        
                    # Try to parse as JSON lines
                    lines = content.strip().split('\n')
                    data = []
                    for line in lines:
                        if line.strip():
                            try:
                                data.append(json.loads(line))
                            except json.JSONDecodeError:
                                # If not JSON, treat as plain text
                                data.append(line.strip())
                    
                    self.logger.info("Successfully loaded text dump file")
                    return data
                    
                except Exception as e:
                    raise Exception(f"Unable to parse dump file format: {str(e)}")
    
    def categorize_node(self, node: Dict[str, Any]) -> Optional[str]:
        """
        Categorize a knowledge graph node based on its content.
        
        Args:
            node (Dict[str, Any]): Node data from the knowledge graph
            
        Returns:
            Optional[str]: Category ('weakness', 'ttp', or 'mitigation') or None
        """
        # Extract text content from the node
        text_content = self._extract_text_from_node(node)
        text_lower = text_content.lower()
        
        # Check explicit type/category fields first
        if isinstance(node, dict):
            explicit_type = node.get('type', '').lower()
            explicit_category = node.get('category', '').lower()
            
            if explicit_type in ['weakness', 'vulnerability'] or explicit_category == 'weakness':
                return 'weakness'
            elif explicit_type in ['technique', 'tactic', 'procedure', 'attack'] or explicit_category == 'ttp':
                return 'ttp'
            elif explicit_type in ['mitigation', 'countermeasure', 'defense'] or explicit_category == 'mitigation':
                return 'mitigation'
        
        # Check for weakness patterns
        for pattern in self.weakness_patterns:
            if re.search(pattern, text_lower, re.IGNORECASE):
                return 'weakness'
        
        # Check for TTP patterns
        for pattern in self.ttp_patterns:
            if re.search(pattern, text_lower, re.IGNORECASE):
                return 'ttp'
        
        # Check for mitigation patterns
        for pattern in self.mitigation_patterns:
            if re.search(pattern, text_lower, re.IGNORECASE):
                return 'mitigation'
        
        return None
    
    def _extract_text_from_node(self, node: Union[Dict, str, Any]) -> str:
        """
        Extract text content from a node regardless of its structure.
        
        Args:
            node (Union[Dict, str, Any]): Node data
            
        Returns:
            str: Extracted text content
        """
        if isinstance(node, str):
            return node
        
        if isinstance(node, dict):
            text_parts = []
            
            # Common fields that might contain relevant text
            text_fields = [
                'name', 'title', 'description', 'content', 'text', 'label',
                'id', 'type', 'category', 'technique_name', 'tactic_name',
                'mitigation_name', 'weakness_name', 'cve_id', 'cwe_id',
                'attack_id', 'mitigation_id'
            ]
            
            for field in text_fields:
                if field in node and node[field]:
                    text_parts.append(str(node[field]))
            
            # If no specific fields found, concatenate all string values
            if not text_parts:
                for key, value in node.items():
                    if isinstance(value, str):
                        text_parts.append(value)
                    elif isinstance(value, (list, dict)):
                        text_parts.append(self._extract_text_from_node(value))
            
            return ' '.join(text_parts)
        
        if isinstance(node, list):
            return ' '.join([self._extract_text_from_node(item) for item in node])
        
        return str(node)
    
    def parse_knowledge_graph(self, data: Any) -> Dict[str, List[Dict]]:
        """
        Parse knowledge graph data and categorize nodes.
        
        Args:
            data (Any): Knowledge graph data from dump file
            
        Returns:
            Dict[str, List[Dict]]: Categorized data with 'weakness', 'ttp', and 'mitigation' keys
        """
        self.logger.info("Starting knowledge graph parsing...")
        
        # Reset data containers
        self.weaknesses = []
        self.ttps = []
        self.mitigations = []
        
        # Handle different data structures
        nodes = self._extract_nodes_from_data(data)
        
        total_nodes = len(nodes)
        self.logger.info(f"Processing {total_nodes} nodes...")
        
        categorized_count = 0
        
        for i, node in enumerate(nodes):
            if i % 1000 == 0:  # Log progress every 1000 nodes
                self.logger.info(f"Processed {i}/{total_nodes} nodes")
            
            category = self.categorize_node(node)
            
            if category == 'weakness':
                self.weaknesses.append(node)
                categorized_count += 1
            elif category == 'ttp':
                self.ttps.append(node)
                categorized_count += 1
            elif category == 'mitigation':
                self.mitigations.append(node)
                categorized_count += 1
        
        self.logger.info(f"Parsing completed. Categorized {categorized_count}/{total_nodes} nodes")
        self.logger.info(f"Found: {len(self.weaknesses)} weaknesses, "
                        f"{len(self.ttps)} TTPs, {len(self.mitigations)} mitigations")
        
        return {
            'weakness': self.weaknesses,
            'ttp': self.ttps,
            'mitigation': self.mitigations
        }
    
    def _extract_nodes_from_data(self, data: Any) -> List[Dict]:
        """
        Extract nodes from various data structures.
        
        Args:
            data (Any): Raw data from dump file
            
        Returns:
            List[Dict]: List of nodes to process
        """
        nodes = []
        
        if isinstance(data, list):
            # Data is already a list of nodes
            nodes = data
        elif isinstance(data, dict):
            # Look for common knowledge graph structures
            if 'nodes' in data:
                nodes = data['nodes']
            elif 'vertices' in data:
                nodes = data['vertices']
            elif 'entities' in data:
                nodes = data['entities']
            elif 'graph' in data and isinstance(data['graph'], dict):
                if 'nodes' in data['graph']:
                    nodes = data['graph']['nodes']
            else:
                # Treat the dict itself as a single node
                nodes = [data]
        else:
            # Convert other types to a single-item list
            nodes = [{'content': str(data)}]
        
        # Ensure all nodes are dictionaries
        processed_nodes = []
        for node in nodes:
            if isinstance(node, dict):
                processed_nodes.append(node)
            else:
                processed_nodes.append({'content': str(node)})
        
        return processed_nodes
    
    def parse_dump_file(self, file_path: str) -> Dict[str, List[Dict]]:
        """
        Parse a dump file and return categorized threat intelligence data.
        
        Args:
            file_path (str): Path to the dump file
            
        Returns:
            Dict[str, List[Dict]]: Dictionary with 'weakness', 'ttp', and 'mitigation' keys
        """
        try:
            # Load the dump file
            data = self.load_dump_file(file_path)
            
            # Parse and categorize the data
            result = self.parse_knowledge_graph(data)
            
            return result
            
        except Exception as e:
            self.logger.error(f"Error parsing dump file: {str(e)}")
            # Return empty categories on error
            return {
                'weakness': [],
                'ttp': [],
                'mitigation': []
            }
    
    def export_categorized_data(self, data: Dict[str, List[Dict]], 
                               output_path: str, format: str = 'json') -> bool:
        """
        Export categorized data to a file.
        
        Args:
            data (Dict[str, List[Dict]]): Categorized data
            output_path (str): Output file path
            format (str): Output format ('json' or 'pickle')
            
        Returns:
            bool: True if export successful, False otherwise
        """
        try:
            output_path = Path(output_path)
            
            if format.lower() == 'json':
                with open(output_path, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
            elif format.lower() == 'pickle':
                with open(output_path, 'wb') as f:
                    pickle.dump(data, f)
            else:
                raise ValueError(f"Unsupported format: {format}")
            
            self.logger.info(f"Data exported to {output_path}")
            return True
            
        except Exception as e:
            self.logger.error(f"Error exporting data: {str(e)}")
            return False
    
    def get_statistics(self, data: Dict[str, List[Dict]]) -> Dict[str, Any]:
        """
        Get statistics about the categorized data.
        
        Args:
            data (Dict[str, List[Dict]]): Categorized data
            
        Returns:
            Dict[str, Any]: Statistics about the data
        """
        total_items = sum(len(category_data) for category_data in data.values())
        
        stats = {
            'total_items': total_items,
            'weakness_count': len(data.get('weakness', [])),
            'ttp_count': len(data.get('ttp', [])),
            'mitigation_count': len(data.get('mitigation', [])),
            'weakness_percentage': round(len(data.get('weakness', [])) / total_items * 100, 2) if total_items > 0 else 0,
            'ttp_percentage': round(len(data.get('ttp', [])) / total_items * 100, 2) if total_items > 0 else 0,
            'mitigation_percentage': round(len(data.get('mitigation', [])) / total_items * 100, 2) if total_items > 0 else 0
        }
        
        return stats


def parse_threat_ckg_dump(file_path: str, log_level: int = logging.INFO) -> Dict[str, List[Dict]]:
    """
    Convenience function to parse a threat CKG dump file.
    
    Args:
        file_path (str): Path to the dump file
        log_level (int): Logging level
        
    Returns:
        Dict[str, List[Dict]]: Dictionary with 'weakness', 'ttp', and 'mitigation' keys
    """
    parser = ThreatCKGParser(log_level=log_level)
    return parser.parse_dump_file(file_path)


def main():
    """
    Example usage of the ThreatCKGParser.
    """
    import sys
    
    if len(sys.argv) != 2:
        print("Usage: python parse_threat_ckg.py <dump_file_path>")
        return
    
    dump_file = sys.argv[1]
    
    print(f"Parsing threat CKG dump file: {dump_file}")
    
    # Parse the dump file
    parser = ThreatCKGParser(log_level=logging.INFO)
    result = parser.parse_dump_file(dump_file)
    
    # Get statistics
    stats = parser.get_statistics(result)
    
    print("\n" + "="*60)
    print("PARSING RESULTS")
    print("="*60)
    print(f"Total items processed: {stats['total_items']}")
    print(f"Weaknesses found: {stats['weakness_count']} ({stats['weakness_percentage']}%)")
    print(f"TTPs found: {stats['ttp_count']} ({stats['ttp_percentage']}%)")
    print(f"Mitigations found: {stats['mitigation_count']} ({stats['mitigation_percentage']}%)")
    
    # Show sample items from each category
    for category, items in result.items():
        if items:
            print(f"\nSample {category.upper()} items (first 3):")
            for i, item in enumerate(items[:3]):
                sample_text = parser._extract_text_from_node(item)[:100]
                print(f"  {i+1}. {sample_text}...")
    
    # Export results
    output_file = f"parsed_threat_ckg_{Path(dump_file).stem}.json"
    if parser.export_categorized_data(result, output_file):
        print(f"\nResults exported to: {output_file}")


if __name__ == "__main__":
    main()
