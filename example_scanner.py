#!/usr/bin/env python3
"""
Forkbomb Scanner - Example Implementation
Scans files for known forkbomb patterns using the comprehensive database
"""

import json
import re
import sys
import os
from pathlib import Path
from typing import List, Tuple, Dict

class ForkbombScanner:
    def __init__(self, database_path: str = 'forkbomb_database.json'):
        """Initialize scanner with forkbomb pattern database"""
        self.database_path = database_path
        self.patterns = []
        self.pattern_info = []
        self.load_patterns()
    
    def load_patterns(self):
        """Load patterns from JSON database"""
        try:
            with open(self.database_path, 'r') as f:
                data = json.load(f)
            
            for bomb in data['forkbombs']:
                # Add main pattern
                try:
                    pattern = re.compile(bomb['pattern'], re.MULTILINE | re.DOTALL)
                    self.patterns.append(pattern)
                    self.pattern_info.append({
                        'id': bomb['id'],
                        'system': bomb['system'],
                        'description': bomb['description'],
                        'severity': bomb['severity'],
                        'pattern': bomb['pattern']
                    })
                except re.error as e:
                    print(f"Warning: Invalid regex pattern for {bomb['system']}: {e}", file=sys.stderr)
                
                # Add variations
                for variation in bomb.get('variations', []):
                    try:
                        pattern = re.compile(variation, re.MULTILINE | re.DOTALL)
                        self.patterns.append(pattern)
                        self.pattern_info.append({
                            'id': bomb['id'],
                            'system': bomb['system'],
                            'description': f"{bomb['description']} (variation)",
                            'severity': bomb['severity'],
                            'pattern': variation
                        })
                    except re.error:
                        continue
            
            print(f"Loaded {len(self.patterns)} patterns from database")
        
        except FileNotFoundError:
            print(f"Error: Database file '{self.database_path}' not found", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error: Invalid JSON in database: {e}", file=sys.stderr)
            sys.exit(1)
    
    def scan_content(self, content: str) -> List[Dict]:
        """Scan content for forkbomb patterns"""
        matches = []
        
        for i, pattern in enumerate(self.patterns):
            match = pattern.search(content)
            if match:
                info = self.pattern_info[i].copy()
                info['matched_text'] = match.group(0)[:100]  # First 100 chars
                info['position'] = match.start()
                matches.append(info)
        
        return matches
    
    def scan_file(self, filepath: str) -> Tuple[bool, List[Dict]]:
        """Scan a single file for forkbombs"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            matches = self.scan_content(content)
            return len(matches) > 0, matches
        
        except Exception as e:
            print(f"Error scanning {filepath}: {e}", file=sys.stderr)
            return False, []
    
    def scan_directory(self, directory: str, recursive: bool = True) -> Dict:
        """Scan all files in a directory"""
        results = {
            'total_files': 0,
            'infected_files': 0,
            'clean_files': 0,
            'detections': []
        }
        
        path = Path(directory)
        
        if recursive:
            files = path.rglob('*')
        else:
            files = path.glob('*')
        
        for file_path in files:
            if file_path.is_file():
                results['total_files'] += 1
                is_infected, matches = self.scan_file(str(file_path))
                
                if is_infected:
                    results['infected_files'] += 1
                    results['detections'].append({
                        'file': str(file_path),
                        'matches': matches
                    })
                else:
                    results['clean_files'] += 1
        
        return results
    
    def print_results(self, results: Dict):
        """Print scan results in a readable format"""
        print("\n" + "="*70)
        print("FORKBOMB SCAN RESULTS")
        print("="*70)
        print(f"Total files scanned: {results['total_files']}")
        print(f"Clean files: {results['clean_files']}")
        print(f"Infected files: {results['infected_files']}")
        print("="*70)
        
        if results['infected_files'] > 0:
            print("\n⚠️  THREATS DETECTED ⚠️\n")
            
            for detection in results['detections']:
                print(f"\n📁 File: {detection['file']}")
                print(f"   Threats found: {len(detection['matches'])}")
                
                for match in detection['matches']:
                    print(f"\n   🔴 Threat ID: {match['id']}")
                    print(f"      System: {match['system']}")
                    print(f"      Severity: {match['severity'].upper()}")
                    print(f"      Description: {match['description']}")
                    print(f"      Pattern: {match['pattern'][:80]}...")
                    print(f"      Matched: {match['matched_text'][:80]}...")
                
                print("\n   " + "-"*66)
        else:
            print("\n✅ No threats detected. All files are clean.\n")

def main():
    """Main entry point"""
    if len(sys.argv) < 2:
        print("Usage: python example_scanner.py <file_or_directory> [--recursive]")
        print("\nExample:")
        print("  python example_scanner.py suspicious_script.sh")
        print("  python example_scanner.py /path/to/scan --recursive")
        sys.exit(1)
    
    target = sys.argv[1]
    recursive = '--recursive' in sys.argv or '-r' in sys.argv
    
    # Initialize scanner
    scanner = ForkbombScanner()
    
    # Check if target is file or directory
    if os.path.isfile(target):
        print(f"\nScanning file: {target}")
        is_infected, matches = scanner.scan_file(target)
        
        results = {
            'total_files': 1,
            'infected_files': 1 if is_infected else 0,
            'clean_files': 0 if is_infected else 1,
            'detections': [{'file': target, 'matches': matches}] if is_infected else []
        }
        
        scanner.print_results(results)
        sys.exit(1 if is_infected else 0)
    
    elif os.path.isdir(target):
        print(f"\nScanning directory: {target}")
        print(f"Recursive: {recursive}")
        
        results = scanner.scan_directory(target, recursive)
        scanner.print_results(results)
        sys.exit(1 if results['infected_files'] > 0 else 0)
    
    else:
        print(f"Error: '{target}' is not a valid file or directory", file=sys.stderr)
        sys.exit(1)

if __name__ == '__main__':
    main()
