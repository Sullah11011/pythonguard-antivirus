############################################################################
# PYTHONGUARD ANTIVIRUS - Complete Educational Implementation for Google Colab
############################################################################
# Educational cybersecurity project for malware detection research
# Safe to execute in Google Colab environments for educational testing
############################################################################

# CELL 1: INSTALL DEPENDENCIES
############################################################################
print("Installing dependencies...")
import subprocess
import sys

# Core dependencies
dependencies = [
    'pandas',
    'gradio',
    'watchdog',
    'yara-python',
]

for package in dependencies:
    try:
        __import__({'yara-python': 'yara'}.get(package, package.replace('-', '_')))
        print(f"✓ {package} already installed")
    except ImportError:
        print(f"Installing {package}...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", package])
        print(f"✓ {package} installed")

print("\n✓ All dependencies ready!")


# CELL 2: IMPORTS AND CONFIGURATION
############################################################################
import os
import sys
import hashlib
import json
import logging
import re
import time
import shutil
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
import pandas as pd
import mimetypes
from collections import defaultdict

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('antivirus.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('PythonGuard')

print("✓ Imports configured successfully")


# CELL 3: DATA STRUCTURES AND CONFIGURATION
############################################################################
@dataclass
class ScanResult:
    """Represents a single file scan result"""
    file_path: str
    file_size: int
    sha256: str
    file_type: str
    detection: Optional[str] = None
    detection_type: Optional[str] = None  # 'signature' or 'heuristic'
    risk_score: int = 0
    risk_level: str = 'SAFE'
    reasons: List[str] = None
    modification_time: str = None

    def __post_init__(self):
        if self.reasons is None:
            self.reasons = []

@dataclass
class QuarantineEntry:
    """Represents a quarantined file"""
    original_path: str
    sha256: str
    quarantine_date: str
    detection_reason: str
    quarantine_path: str
    quarantine_id: str

class Config:
    """Global configuration"""
    QUARANTINE_DIR = "antivirus_quarantine"
    MAX_FILE_SIZE = 500 * 1024 * 1024  # 500 MB
    CHUNK_SIZE = 8192  # For streaming hash calculation
    LOG_FILE = "antivirus.log"
    
    # Risk score thresholds
    RISK_THRESHOLDS = {
        'SAFE': (0, 20),
        'LOW': (21, 40),
        'MEDIUM': (41, 70),
        'HIGH': (71, 100)
    }
    
    # Suspicious indicators
    SUSPICIOUS_EXTENSIONS = [
        '.exe', '.dll', '.scr', '.vbs', '.js', '.bat', '.cmd',
        '.com', '.pif', '.msi', '.jar', '.ps1', '.psm1'
    ]
    
    DANGEROUS_STRINGS = [
        'WScript.Shell',
        'CreateObject',
        'exec(',
        'eval(',
        'subprocess.call',
        '__import__',
        'os.system',
        'urllib',
        'requests.get',
        'ctypes.windll',
        'win32api',
        'SetValueEx',
        'HKEY_LOCAL_MACHINE'
    ]

# Initialize quarantine directory
os.makedirs(Config.QUARANTINE_DIR, exist_ok=True)
logger.info("PythonGuard Antivirus initialized")
print("✓ Configuration ready")


# CELL 4: HASHING ENGINE
############################################################################
class FileHasher:
    """Calculate file hashes efficiently using streaming"""
    
    @staticmethod
    def calculate_sha256(file_path: str) -> Tuple[str, bool]:
        """
        Calculate SHA-256 hash of a file using streaming to handle large files.
        
        Args:
            file_path: Path to file
            
        Returns:
            Tuple of (hash, success)
        """
        try:
            sha256_hash = hashlib.sha256()
            
            with open(file_path, 'rb') as f:
                # Stream in chunks to avoid loading entire file into memory
                while True:
                    chunk = f.read(Config.CHUNK_SIZE)
                    if not chunk:
                        break
                    sha256_hash.update(chunk)
            
            return sha256_hash.hexdigest(), True
        except Exception as e:
            logger.warning(f"Failed to hash {file_path}: {str(e)}")
            return "", False
    
    @staticmethod
    def get_file_info(file_path: str) -> Dict:
        """Get file metadata"""
        try:
            stat = os.stat(file_path)
            return {
                'size': stat.st_size,
                'modified': datetime.fromtimestamp(stat.st_mtime).isoformat()
            }
        except Exception as e:
            logger.warning(f"Failed to get file info for {file_path}: {str(e)}")
            return {'size': 0, 'modified': 'unknown'}

print("✓ FileHasher ready")


# CELL 5: SIGNATURE DATABASE
############################################################################
class SignatureDatabase:
    """Manage malware signatures"""
    
    def __init__(self):
        """Initialize with known malware signatures"""
        self.signatures: Dict[str, Dict] = {}
        self._initialize_default_signatures()
    
    def _initialize_default_signatures(self):
        """Load default safe test signatures"""
        # This is a test signature for the harmless test file we'll create
        # In production, these would come from threat intelligence feeds
        self.signatures = {
            # Format: "hash": {"name": "Family.Type.Variant", "severity": "LEVEL"}
            # We'll add the test file hash after creating it
        }
    
    def add_signature(self, file_hash: str, name: str, severity: str = "HIGH"):
        """Add a malware signature"""
        self.signatures[file_hash] = {
            "name": name,
            "severity": severity
        }
        logger.info(f"Added signature: {name}")
    
    def check_signature(self, file_hash: str) -> Optional[Dict]:
        """Check if file hash matches known malware"""
        return self.signatures.get(file_hash)
    
    def load_from_file(self, path: str):
        """Load signatures from JSON file"""
        try:
            with open(path, 'r') as f:
                self.signatures = json.load(f)
            logger.info(f"Loaded {len(self.signatures)} signatures from {path}")
        except Exception as e:
            logger.error(f"Failed to load signatures: {str(e)}")
    
    def save_to_file(self, path: str):
        """Save signatures to JSON file"""
        try:
            with open(path, 'w') as f:
                json.dump(self.signatures, f, indent=2)
            logger.info(f"Saved {len(self.signatures)} signatures to {path}")
        except Exception as e:
            logger.error(f"Failed to save signatures: {str(e)}")
    
    def get_signature_count(self) -> int:
        """Get number of loaded signatures"""
        return len(self.signatures)

sig_db = SignatureDatabase()
print("✓ SignatureDatabase ready")


# CELL 6: HEURISTIC DETECTION ENGINE
############################################################################
class HeuristicScanner:
    """Analyze files for suspicious characteristics"""
    
    def __init__(self):
        self.file_hasher = FileHasher()
    
    def calculate_risk_score(self, file_path: str) -> Tuple[int, List[str]]:
        """
        Calculate risk score based on multiple heuristic indicators.
        
        Risk Score Scale:
        0-20:   SAFE
        21-40:  LOW RISK
        41-70:  MEDIUM RISK
        71-100: HIGH RISK
        """
        risk_score = 0
        reasons = []
        
        try:
            file_name = os.path.basename(file_path)
            
            # Check 1: Suspicious double extension
            if self._check_double_extension(file_name):
                risk_score += 25
                reasons.append("Double file extension detected (e.g., file.pdf.exe)")
            
            # Check 2: Suspicious executable extensions
            if self._check_suspicious_extension(file_name):
                risk_score += 20
                reasons.append("Suspicious executable extension")
            
            # Check 3: High entropy (indicates compression/encryption)
            entropy = self._calculate_entropy(file_path)
            if entropy > 7.5:
                risk_score += 15
                reasons.append(f"High entropy detected ({entropy:.2f}) - possible obfuscation")
            
            # Check 4: Suspicious strings in text files
            if self._is_text_file(file_path):
                suspicious_count = self._check_suspicious_strings(file_path)
                if suspicious_count > 0:
                    risk_score += min(20, suspicious_count * 5)
                    reasons.append(f"Found {suspicious_count} suspicious string(s)")
            
            # Check 5: Suspicious PowerShell indicators
            if self._check_powershell_indicators(file_path):
                risk_score += 20
                reasons.append("Suspicious PowerShell commands detected")
            
            # Check 6: Suspicious shell commands
            if self._check_shell_commands(file_path):
                risk_score += 20
                reasons.append("Suspicious shell commands detected")
            
            # Check 7: Download and execute patterns
            if self._check_download_execute(file_path):
                risk_score += 25
                reasons.append("Download-and-execute pattern detected")
            
            # Cap score at 100
            risk_score = min(100, risk_score)
            
        except Exception as e:
            logger.warning(f"Error analyzing {file_path}: {str(e)}")
        
        return risk_score, reasons
    
    def _check_double_extension(self, filename: str) -> bool:
        """Detect double extensions like document.pdf.exe"""
        parts = filename.rsplit('.', 2)
        if len(parts) == 3 and parts[2].lower() in ['exe', 'bat', 'cmd', 'scr', 'vbs', 'ps1']:
            return True
        return False
    
    def _check_suspicious_extension(self, filename: str) -> bool:
        """Check for suspicious file extensions"""
        _, ext = os.path.splitext(filename)
        return ext.lower() in Config.SUSPICIOUS_EXTENSIONS
    
    def _calculate_entropy(self, file_path: str, sample_size: int = 10000) -> float:
        """Calculate Shannon entropy of file (high entropy = compressed/encrypted)"""
        try:
            with open(file_path, 'rb') as f:
                data = f.read(sample_size)
            
            if not data:
                return 0.0
            
            entropy = 0.0
            for i in range(256):
                freq = data.count(bytes([i]))
                if freq > 0:
                    p = freq / len(data)
                    entropy -= p * (p and __import__('math').log2(p))
            
            return entropy
        except:
            return 0.0
    
    def _is_text_file(self, file_path: str) -> bool:
        """Determine if file is likely text-based"""
        _, ext = os.path.splitext(file_path.lower())
        text_extensions = ['.txt', '.py', '.js', '.vbs', '.bat', '.cmd', '.ps1', '.sh']
        return ext in text_extensions
    
    def _check_suspicious_strings(self, file_path: str) -> int:
        """Count suspicious strings in text files"""
        count = 0
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(100000)  # Read first 100KB
            
            for suspicious_string in Config.DANGEROUS_STRINGS:
                count += content.count(suspicious_string)
        except:
            pass
        
        return count
    
    def _check_powershell_indicators(self, file_path: str) -> bool:
        """Detect suspicious PowerShell patterns"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(100000)
            
            ps_patterns = [
                r'-enc\s',  # Encoded commands
                r'IEX\s',   # Invoke-Expression
                r'DownloadString',
                r'FromBase64String',
                r'bypass',
                r'-nop',    # No profile
            ]
            
            for pattern in ps_patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return True
        except:
            pass
        
        return False
    
    def _check_shell_commands(self, file_path: str) -> bool:
        """Detect suspicious shell commands"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(100000)
            
            shell_patterns = [
                r'curl.*\|.*sh',
                r'wget.*\|.*bash',
                r'nc.*-e',
                r'rm\s+-rf',
                r'dd\s+if=',
            ]
            
            for pattern in shell_patterns:
                if re.search(pattern, content):
                    return True
        except:
            pass
        
        return False
    
    def _check_download_execute(self, file_path: str) -> bool:
        """Detect download-and-execute patterns"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read(100000)
            
            patterns = [
                r'urllib.*open.*exec',
                r'requests.*post.*exec',
                r'DownloadFile.*ExecuteScript',
                r'certutil.*decode',
            ]
            
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    return True
        except:
            pass
        
        return False
    
    def get_risk_level(self, risk_score: int) -> str:
        """Convert risk score to risk level"""
        for level, (low, high) in Config.RISK_THRESHOLDS.items():
            if low <= risk_score <= high:
                return level
        return 'SAFE'

heuristic_scanner = HeuristicScanner()
print("✓ HeuristicScanner ready")


# CELL 7: OPTIONAL YARA SCANNER
############################################################################
class YaraScanner:
    """Optional YARA-based detection"""
    
    def __init__(self):
        self.available = False
        self.rules = None
        self._initialize_yara()
    
    def _initialize_yara(self):
        """Attempt to initialize YARA"""
        try:
            import yara
            self.yara = yara
            self.available = True
            logger.info("YARA scanner available")
        except ImportError:
            logger.warning("YARA not available - signature-based and heuristic detection will still work")
            self.available = False
    
    def create_safe_demo_rule(self) -> str:
        """Create a safe demonstration YARA rule"""
        rule_content = '''
rule PythonGuard_Demo_Safe {
    meta:
        description = "Safe demonstration rule for testing YARA integration"
        author = "PythonGuard"
        severity = "LOW"
    strings:
        $test1 = "This is a harmless antivirus test file"
        $test2 = "antivirus_test_sample"
    condition:
        any of them
}
'''
        return rule_content
    
    def load_rules(self, rule_text: str) -> bool:
        """Load YARA rules from text"""
        if not self.available:
            return False
        
        try:
            self.rules = self.yara.compile(source=rule_text)
            logger.info("YARA rules loaded successfully")
            return True
        except Exception as e:
            logger.error(f"Failed to load YARA rules: {str(e)}")
            return False
    
    def scan_file(self, file_path: str) -> List[Dict]:
        """Scan file with YARA rules"""
        if not self.available or not self.rules:
            return []
        
        try:
            matches = self.rules.match(file_path)
            results = []
            
            for match in matches:
                results.append({
                    'rule': match.rule,
                    'tags': match.tags,
                    'strings': len(match.strings)
                })
            
            return results
        except Exception as e:
            logger.warning(f"YARA scan failed for {file_path}: {str(e)}")
            return []

yara_scanner = YaraScanner()
if yara_scanner.available:
    demo_rule = yara_scanner.create_safe_demo_rule()
    yara_scanner.load_rules(demo_rule)
    print("✓ YARA Scanner initialized (with safe demo rules)")
else:
    print("✓ YARA Scanner unavailable (will continue with other detection methods)")


# CELL 8: QUARANTINE MANAGER
############################################################################
class QuarantineManager:
    """Manage quarantined files"""
    
    def __init__(self, quarantine_dir: str = Config.QUARANTINE_DIR):
        self.quarantine_dir = quarantine_dir
        self.metadata_file = os.path.join(quarantine_dir, "quarantine_metadata.json")
        self.metadata = self._load_metadata()
        os.makedirs(quarantine_dir, exist_ok=True)
    
    def _load_metadata(self) -> Dict:
        """Load quarantine metadata"""
        if os.path.exists(self.metadata_file):
            try:
                with open(self.metadata_file, 'r') as f:
                    return json.load(f)
            except:
                return {}
        return {}
    
    def _save_metadata(self):
        """Save quarantine metadata"""
        try:
            with open(self.metadata_file, 'w') as f:
                json.dump(self.metadata, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save quarantine metadata: {str(e)}")
    
    def quarantine_file(self, file_path: str, sha256: str, reason: str) -> Tuple[bool, str]:
        """
        Move a file to quarantine.
        
        Returns:
            Tuple of (success, quarantine_id)
        """
        try:
            if not os.path.exists(file_path):
                return False, "File not found"
            
            # Generate unique quarantine ID
            quarantine_id = f"QT_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{sha256[:8]}"
            quarantine_path = os.path.join(self.quarantine_dir, quarantine_id + ".quarantine")
            
            # Move file to quarantine
            shutil.move(file_path, quarantine_path)
            
            # Store metadata
            entry = {
                'original_path': file_path,
                'sha256': sha256,
                'quarantine_date': datetime.now().isoformat(),
                'detection_reason': reason,
                'quarantine_path': quarantine_path,
                'quarantine_id': quarantine_id
            }
            
            self.metadata[quarantine_id] = entry
            self._save_metadata()
            
            logger.info(f"File quarantined: {file_path} -> {quarantine_id}")
            return True, quarantine_id
        
        except Exception as e:
            logger.error(f"Failed to quarantine file: {str(e)}")
            return False, str(e)
    
    def restore_file(self, quarantine_id: str, restore_path: Optional[str] = None) -> Tuple[bool, str]:
        """
        Restore a quarantined file.
        Requires explicit confirmation (returned in message).
        """
        try:
            if quarantine_id not in self.metadata:
                return False, "Quarantine ID not found"
            
            entry = self.metadata[quarantine_id]
            quarantine_path = entry['quarantine_path']
            
            if not os.path.exists(quarantine_path):
                return False, "Quarantined file not found"
            
            # Use original path or provided restore path
            restore_to = restore_path or entry['original_path']
            
            # Create directory if needed
            restore_parent = os.path.dirname(restore_to)
            if restore_parent:
                os.makedirs(restore_parent, exist_ok=True)
            
            # Restore file
            shutil.move(quarantine_path, restore_to)
            
            # Remove metadata entry
            del self.metadata[quarantine_id]
            self._save_metadata()
            
            logger.info(f"File restored: {quarantine_id} -> {restore_to}")
            return True, f"File restored to {restore_to}"
        
        except Exception as e:
            logger.error(f"Failed to restore file: {str(e)}")
            return False, str(e)
    
    def list_quarantined(self) -> pd.DataFrame:
        """List all quarantined files"""
        if not self.metadata:
            return pd.DataFrame(columns=['Quarantine ID', 'Original Path', 'SHA256', 'Quarantine Date', 'Reason'])
        
        data = []
        for qid, entry in self.metadata.items():
            data.append({
                'Quarantine ID': qid,
                'Original Path': entry['original_path'],
                'SHA256': entry['sha256'][:16] + '...',
                'Quarantine Date': entry['quarantine_date'],
                'Reason': entry['detection_reason']
            })
        
        return pd.DataFrame(data)
    
    def get_quarantine_count(self) -> int:
        """Get number of quarantined files"""
        return len(self.metadata)

quarantine_manager = QuarantineManager()
print("✓ QuarantineManager ready")


# CELL 9: MAIN ANTIVIRUS SCANNER
############################################################################
class AntivirusScanner:
    """Main antivirus scanning engine"""
    
    def __init__(self):
        self.file_hasher = FileHasher()
        self.signature_db = sig_db
        self.heuristic_scanner = heuristic_scanner
        self.yara_scanner = yara_scanner
        self.quarantine_manager = quarantine_manager
        self.scan_results = []
        self.scan_start_time = None
        self.scan_end_time = None
        self.scan_directory = None
    
    def scan_file(self, file_path: str) -> Optional[ScanResult]:
        """Scan a single file"""
        try:
            if not os.path.exists(file_path):
                logger.warning(f"File not found: {file_path}")
                return None
            
            # Check file size
            file_size = os.path.getsize(file_path)
            if file_size > Config.MAX_FILE_SIZE:
                logger.warning(f"File too large (>{Config.MAX_FILE_SIZE}): {file_path}")
                return None
            
            # Get file info
            file_info = self.file_hasher.get_file_info(file_path)
            
            # Calculate hash
            sha256, hash_success = self.file_hasher.calculate_sha256(file_path)
            if not hash_success:
                return None
            
            # Get file type
            file_type = self._get_file_type(file_path)
            
            # Initialize result
            result = ScanResult(
                file_path=file_path,
                file_size=file_size,
                sha256=sha256,
                file_type=file_type,
                modification_time=file_info.get('modified', 'unknown')
            )
            
            # Check signature database
            sig_match = self.signature_db.check_signature(sha256)
            if sig_match:
                result.detection = sig_match['name']
                result.detection_type = 'signature'
                result.risk_score = 100
                result.risk_level = 'HIGH'
                result.reasons = [f"Signature match: {sig_match['name']}"]
                logger.warning(f"SIGNATURE DETECTION: {file_path} ({sig_match['name']})")
            else:
                # Heuristic analysis
                risk_score, reasons = self.heuristic_scanner.calculate_risk_score(file_path)
                result.risk_score = risk_score
                result.risk_level = self.heuristic_scanner.get_risk_level(risk_score)
                result.reasons = reasons
                
                if risk_score > 40:
                    result.detection = f"Suspicious.Heuristic.{result.risk_level}"
                    result.detection_type = 'heuristic'
                    logger.warning(f"HEURISTIC DETECTION: {file_path} (Risk: {risk_score})")
            
            # YARA scanning (if available)
            if self.yara_scanner.available and self.yara_scanner.rules:
                yara_matches = self.yara_scanner.scan_file(file_path)
                if yara_matches:
                    for match in yara_matches:
                        result.reasons.append(f"YARA match: {match['rule']}")
                        if not result.detection:
                            result.detection = f"Yara.{match['rule']}"
                            result.detection_type = 'yara'
            
            return result
        
        except PermissionError:
            logger.warning(f"Permission denied: {file_path}")
            return None
        except Exception as e:
            logger.error(f"Error scanning {file_path}: {str(e)}")
            return None
    
    def scan_directory(self, directory: str, recursive: bool = True) -> List[ScanResult]:
        """
        Scan directory for files.
        
        Args:
            directory: Path to directory
            recursive: Whether to scan subdirectories
            
        Returns:
            List of scan results
        """
        results = []
        self.scan_start_time = datetime.now()
        self.scan_directory = directory
        
        try:
            if not os.path.isdir(directory):
                logger.error(f"Not a directory: {directory}")
                return results
            
            logger.info(f"Starting scan of {directory}")
            
            # Prevent scanning quarantine directory
            directory_abs = os.path.abspath(directory)
            quarantine_abs = os.path.abspath(Config.QUARANTINE_DIR)
            if directory_abs == quarantine_abs or directory_abs.startswith(quarantine_abs + os.sep):
                logger.error("Refusing to scan quarantine directory")
                return results
            
            # Collect all files
            file_paths = []
            
            if recursive:
                for root, dirs, files in os.walk(directory):
                    # Skip quarantine directory
                    root_abs = os.path.abspath(root)
                    quarantine_abs = os.path.abspath(Config.QUARANTINE_DIR)
                    if root_abs == quarantine_abs or root_abs.startswith(quarantine_abs + os.sep):
                        continue
                    
                    for file in files:
                        file_path = os.path.join(root, file)
                        if os.path.isfile(file_path) and not os.path.islink(file_path):
                            file_paths.append(file_path)
            else:
                for file in os.listdir(directory):
                    file_path = os.path.join(directory, file)
                    if os.path.isfile(file_path) and not os.path.islink(file_path):
                        file_paths.append(file_path)
            
            # Scan files
            print(f"\nScanning {len(file_paths)} files...")
            for i, file_path in enumerate(file_paths):
                if (i + 1) % max(1, len(file_paths) // 10) == 0:
                    print(f"  Progress: {i + 1}/{len(file_paths)}")
                
                result = self.scan_file(file_path)
                if result:
                    results.append(result)
            
            self.scan_results = results
            self.scan_end_time = datetime.now()
            
            logger.info(f"Scan complete: {len(results)} files scanned")
            
        except Exception as e:
            logger.error(f"Error scanning directory: {str(e)}")
        
        return results
    
    def _get_file_type(self, file_path: str) -> str:
        """Determine file type"""
        _, ext = os.path.splitext(file_path)
        mime_type, _ = mimetypes.guess_type(file_path)
        
        if ext:
            return f"{ext.lower()} ({mime_type or 'unknown'})"
        return mime_type or 'unknown'
    
    def get_statistics(self) -> Dict:
        """Get scan statistics"""
        if not self.scan_results:
            return {}
        
        detected = [r for r in self.scan_results if r.detection]
        signature_detections = [r for r in detected if r.detection_type == 'signature']
        heuristic_detections = [r for r in detected if r.detection_type == 'heuristic']
        
        return {
            'total_files': len(self.scan_results),
            'safe_files': len(self.scan_results) - len(detected),
            'suspicious_files': len(detected),
            'signature_detections': len(signature_detections),
            'heuristic_detections': len(heuristic_detections),
            'high_risk': len([r for r in self.scan_results if r.risk_level == 'HIGH']),
            'medium_risk': len([r for r in self.scan_results if r.risk_level == 'MEDIUM']),
        }

antivirus = AntivirusScanner()
print("✓ AntivirusScanner ready")


# CELL 10: REPORT GENERATION
############################################################################
class ScanReport:
    """Generate scan reports"""
    
    @staticmethod
    def generate_dataframe(results: List[ScanResult]) -> pd.DataFrame:
        """Convert results to DataFrame"""
        data = []
        
        for result in results:
            data.append({
                'File': result.file_path,
                'Size (KB)': result.file_size // 1024,
                'SHA256': result.sha256[:16] + '...',
                'File Type': result.file_type,
                'Detection': result.detection or 'Clean',
                'Detection Type': result.detection_type or '-',
                'Risk Score': result.risk_score,
                'Risk Level': result.risk_level,
                'Reasons': '; '.join(result.reasons) if result.reasons else 'N/A'
            })
        
        return pd.DataFrame(data)
    
    @staticmethod
    def generate_summary_report(scanner: AntivirusScanner) -> str:
        """Generate text summary report"""
        stats = scanner.get_statistics()
        
        report = f"""
╔══════════════════════════════════════════════════════════════════╗
║              PythonGuard Antivirus - Scan Report                ║
╚══════════════════════════════════════════════════════════════════╝
 
📊 SCAN SUMMARY
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Start Time:           {scanner.scan_start_time.strftime('%Y-%m-%d %H:%M:%S') if scanner.scan_start_time else 'N/A'}
End Time:             {scanner.scan_end_time.strftime('%Y-%m-%d %H:%M:%S') if scanner.scan_end_time else 'N/A'}
Duration:             {(scanner.scan_end_time - scanner.scan_start_time).total_seconds():.2f}s if scanner.scan_end_time else 'N/A'
Directory:            {scanner.scan_directory or 'N/A'}
 
📈 RESULTS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Total Files Scanned:  {stats.get('total_files', 0)}
Clean Files:          {stats.get('safe_files', 0)}
Suspicious Files:     {stats.get('suspicious_files', 0)}
 
🔴 DETECTIONS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Signature-Based:      {stats.get('signature_detections', 0)}
Heuristic-Based:      {stats.get('heuristic_detections', 0)}
 
⚠️  RISK BREAKDOWN
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
HIGH Risk:            {stats.get('high_risk', 0)}
MEDIUM Risk:          {stats.get('medium_risk', 0)}
 
✅ Scan Signatures Loaded: {sig_db.get_signature_count()}
🔍 YARA Scanner: {'Available' if yara_scanner.available else 'Not Available'}
 
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
        return report
    
    @staticmethod
    def export_to_csv(results: List[ScanResult], filename: str = "scan_results.csv"):
        """Export results to CSV"""
        df = ScanReport.generate_dataframe(results)
        df.to_csv(filename, index=False)
        logger.info(f"Results exported to {filename}")
        return filename

print("✓ ScanReport ready")


# CELL 11: CREATE SAFE ANTIVIRUS TEST SAMPLE
############################################################################
# Create a harmless test file for demonstration
test_file_path = "antivirus_test_sample.txt"
test_file_content = """This is a harmless antivirus test file.
Created by PythonGuard for educational purposes.
This file should be detected as: PythonGuard.Test.Detection
 
Hash: <to be calculated>
"""
 
with open(test_file_path, 'w') as f:
    f.write(test_file_content)

# Calculate and add test file hash to signatures
test_hash, _ = antivirus.file_hasher.calculate_sha256(test_file_path)
sig_db.add_signature(test_hash, "PythonGuard.Test.Detection", "LOW")
 
print(f"✓ Test file created: {test_file_path}")
print(f"  Test file SHA-256: {test_hash}")
print(f"  Test detection added to signature database")


# CELL 12: TEST THE SCANNER
############################################################################
print("\n" + "="*70)
print("TESTING ANTIVIRUS SCANNER")
print("="*70 + "\n")
 
# Test 1: Scan the test file
print("TEST 1: Scanning harmless test file...")
test_result = antivirus.scan_file(test_file_path)
if test_result:
    print(f"✓ File: {test_result.file_path}")
    print(f"  SHA256: {test_result.sha256}")
    print(f"  Detection: {test_result.detection}")
    print(f"  Risk Level: {test_result.risk_level}")
    print(f"  Risk Score: {test_result.risk_score}\n")
 
# Test 2: Scan current directory
print("TEST 2: Scanning current directory...")
results = antivirus.scan_directory(".", recursive=False)
 
# Display results
df = ScanReport.generate_dataframe(results)
if not df.empty:
    print("\nDetailed Results:")
    print(df.to_string(index=False))
else:
    print("No files with detections in current directory")
 
# Generate summary
print("\n" + ScanReport.generate_summary_report(antivirus))
 
 
# CELL 13: GOOGLE COLAB FILE UPLOAD SCANNER
############################################################################
def scan_uploaded_file():
    """Allow user to upload a file and scan it in Google Colab"""
    try:
        from google.colab import files
        
        print("Upload a file to scan (Colab runtime):")
        print("Note: Uploaded files are temporary and exist only during this session.\n")
        
        uploaded = files.upload()
        
        if not uploaded:
            print("No file uploaded")
            return
        
        for filename, file_data in uploaded.items():
            print(f"\nScanning uploaded file: {filename}")
            
            # Scan the file
            result = antivirus.scan_file(filename)
            
            if result:
                print(f"\n📄 File: {filename}")
                print(f"📊 Size: {result.file_size} bytes")
                print(f"🔐 SHA256: {result.sha256}")
                print(f"📋 Type: {result.file_type}")
                print(f"⚠️  Risk Score: {result.risk_score}/100")
                print(f"🔴 Risk Level: {result.risk_level}")
                
                if result.detection:
                    print(f"🚨 DETECTION: {result.detection}")
                    print(f"📌 Type: {result.detection_type}")
                else:
                    print(f"✅ CLEAN")
                
                if result.reasons:
                    print(f"📝 Reasons:")
                    for reason in result.reasons:
                        print(f"   • {reason}")
                
                # Offer quarantine option
                if result.detection:
                    response = input("\nQuarantine this file? (yes/no): ").lower()
                    if response == 'yes':
                        success, qid = quarantine_manager.quarantine_file(
                            filename,
                            result.sha256,
                            result.detection
                        )
                        if success:
                            print(f"✓ File quarantined with ID: {qid}")
                        else:
                            print(f"✗ Failed to quarantine: {qid}")
            else:
                print(f"Failed to scan {filename}")
    
    except ImportError:
        print("This function requires Google Colab environment")
        print("Run this cell in a Colab notebook to enable file upload")
 
# Make function available for calling
print("✓ Colab file upload scanner ready")
print("  Call: scan_uploaded_file()")
 
 
# CELL 14: DIRECTORY SCANNER WITH INTERACTIVE SELECTION
############################################################################
def scan_directory_interactive():
    """Scan a user-selected directory"""
    print("\n" + "="*70)
    print("DIRECTORY SCANNER")
    print("="*70)
    
    print("\nCurrent working directory:", os.getcwd())
    print("Listing available directories:")
    
    directories = []
    for item in os.listdir("."):
        if os.path.isdir(item) and item not in [Config.QUARANTINE_DIR, '__pycache__']:
            directories.append(item)
    
    print(f"\n  [0] Current directory (.)")
    for i, d in enumerate(directories, 1):
        print(f"  [{i}] {d}")
    
    choice = input("\nEnter directory number (or 'custom' for path): ").strip()
    
    if choice.lower() == 'custom':
        scan_path = input("Enter directory path: ").strip()
    elif choice == '0':
        scan_path = "."
    else:
        try:
            idx = int(choice)
            if 1 <= idx <= len(directories):
                scan_path = directories[idx - 1]
            else:
                print("Invalid choice")
                return
        except ValueError:
            print("Invalid input")
            return
    
    # Ask about recursion
    recursive_input = input("Scan subdirectories? (yes/no): ").lower()
    recursive = recursive_input == 'yes'
    
    # Perform scan
    print(f"\nScanning: {scan_path} (recursive={recursive})")
    results = antivirus.scan_directory(scan_path, recursive=recursive)
    
    # Display results
    df = ScanReport.generate_dataframe(results)
    print("\nScan Results:")
    print(df.to_string(index=False))
    
    # Summary
    print(ScanReport.generate_summary_report(antivirus))
    
    # Save results
    save_choice = input("\nSave results to CSV? (yes/no): ").lower()
    if save_choice == 'yes':
        csv_file = ScanReport.export_to_csv(results)
        print(f"✓ Results saved to {csv_file}")
 
print("✓ Directory scanner ready")
print("  Call: scan_directory_interactive()")
 
 
# CELL 15: OPTIONAL WATCHDOG MONITORING (LIMITED IN COLAB)
############################################################################
def setup_directory_monitoring():
    """
    Set up directory monitoring with watchdog.
    
    NOTE: This demonstrates watchdog functionality but is limited in Google Colab
    because Colab doesn't support true background processes. This is useful for
    local development but won't function as a true real-time antivirus in Colab.
    """
    try:
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
        
        class AntivirusEventHandler(FileSystemEventHandler):
            def __init__(self, scanner):
                self.scanner = scanner
            
            def on_created(self, event):
                if not event.is_directory:
                    print(f"New file detected: {event.src_path}")
                    result = self.scanner.scan_file(event.src_path)
                    if result and result.detection:
                        print(f"🚨 THREAT DETECTED: {result.detection}")
            
            def on_modified(self, event):
                if not event.is_directory and event.src_path.endswith(('.py', '.sh', '.ps1')):
                    print(f"File modified: {event.src_path}")
                    result = self.scanner.scan_file(event.src_path)
                    if result and result.detection:
                        print(f"🚨 THREAT DETECTED: {result.detection}")
        
        def monitor_directory(path: str, duration: int = 30):
            """Monitor directory for a specified duration"""
            print(f"\n⚠️  IMPORTANT LIMITATION IN GOOGLE COLAB:")
            print("    Real-time monitoring requires background processes.")
            print("    This demonstration will run for a limited time.")
            print(f"    Monitoring {path} for {duration} seconds...\n")
            
            event_handler = AntivirusEventHandler(antivirus)
            observer = Observer()
            observer.schedule(event_handler, path, recursive=True)
            observer.start()
            
            try:
                time.sleep(duration)
            except KeyboardInterrupt:
                print("Monitoring stopped by user")
            finally:
                observer.stop()
                observer.join()
                print("Monitoring ended")
        
        print("✓ Watchdog monitoring available")
        print("  Call: monitor_directory(path, duration)")
        
        return monitor_directory
    
    except ImportError:
        print("⚠️  Watchdog not available - directory monitoring disabled")
        return None
 
monitor_directory = setup_directory_monitoring()
 
 
# CELL 16: INTERACTIVE DASHBOARD
############################################################################
def create_dashboard():
    """Create interactive dashboard using Gradio"""
    try:
        import gradio as gr
        
        # State for storing results
        scan_state = {'results': [], 'selected_file': None}
        
        def scan_file_wrapper(file_path):
            """Scan a single file"""
            if not file_path:
                return "Please enter a file path"
            
            result = antivirus.scan_file(file_path)
            if result:
                scan_state['selected_file'] = result
                output = f"""
SCAN RESULT:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
File: {result.file_path}
Size: {result.file_size} bytes
SHA256: {result.sha256}
Type: {result.file_type}
 
Detection: {result.detection or 'Clean'}
Risk Level: {result.risk_level}
Risk Score: {result.risk_score}/100
 
Reasons:
{chr(10).join(f'• {r}' for r in result.reasons) if result.reasons else 'N/A'}
                """
                return output
            return "Failed to scan file"
        
        def scan_directory_wrapper(directory):
            """Scan a directory"""
            if not directory or not os.path.isdir(directory):
                return "Invalid directory"
            
            results = antivirus.scan_directory(directory, recursive=True)
            scan_state['results'] = results
            
            stats = antivirus.get_statistics()
            output = f"""
DIRECTORY SCAN COMPLETE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Files Scanned: {stats.get('total_files', 0)}
Clean: {stats.get('safe_files', 0)}
Suspicious: {stats.get('suspicious_files', 0)}
 
Detections:
  Signature-based: {stats.get('signature_detections', 0)}
  Heuristic-based: {stats.get('heuristic_detections', 0)}
 
Risk Breakdown:
  HIGH: {stats.get('high_risk', 0)}
  MEDIUM: {stats.get('medium_risk', 0)}
            """
            return output
        
        def get_results_table():
            """Get results as table"""
            if not scan_state['results']:
                return pd.DataFrame()
            return ScanReport.generate_dataframe(scan_state['results'])
        
        def quarantine_selected():
            """Quarantine selected file"""
            if not scan_state['selected_file']:
                return "No file selected"
            
            result = scan_state['selected_file']
            if not result.detection:
                return "File is clean - no quarantine needed"
            
            success, qid = quarantine_manager.quarantine_file(
                result.file_path,
                result.sha256,
                result.detection
            )
            
            if success:
                return f"✓ File quarantined: {qid}"
            return f"✗ Failed: {qid}"
        
        def get_quarantine_list():
            """Get list of quarantined files"""
            return quarantine_manager.list_quarantined()
        
        def restore_file_wrapper(qid):
            """Restore a quarantined file"""
            if not qid:
                return "Please enter quarantine ID"
            
            success, msg = quarantine_manager.restore_file(qid)
            return msg
        
        # Build interface
        with gr.Blocks(title="PythonGuard Antivirus Dashboard") as interface:
            gr.Markdown("# 🛡️ PythonGuard Antivirus Dashboard")
            
            with gr.Tabs():
                with gr.TabItem("📁 File Scanner"):
                    with gr.Row():
                        file_path_input = gr.Textbox(label="File Path", placeholder="/path/to/file")
                        scan_btn = gr.Button("Scan File")
                    output = gr.Textbox(label="Results", lines=15)
                    scan_btn.click(scan_file_wrapper, inputs=file_path_input, outputs=output)
                
                with gr.TabItem("📂 Directory Scanner"):
                    with gr.Row():
                        dir_path_input = gr.Textbox(label="Directory Path", value=".")
                        scan_dir_btn = gr.Button("Scan Directory")
                    output = gr.Textbox(label="Results", lines=15)
                    scan_dir_btn.click(scan_directory_wrapper, inputs=dir_path_input, outputs=output)
                
                with gr.TabItem("📊 Results"):
                    results_btn = gr.Button("Refresh Results")
                    results_table = gr.Dataframe(label="Scan Results")
                    results_btn.click(get_results_table, outputs=results_table)
                
                with gr.TabItem("🚨 Quarantine"):
                    with gr.Row():
                        quarantine_btn = gr.Button("Quarantine Selected")
                        quar_msg = gr.Textbox(label="Status")
                    quarantine_btn.click(quarantine_selected, outputs=quar_msg)
                    
                    gr.Markdown("### Quarantined Files")
                    quar_list = gr.Dataframe(label="Quarantine List")
                    refresh_quar = gr.Button("Refresh Quarantine List")
                    refresh_quar.click(get_quarantine_list, outputs=quar_list)
                
                with gr.TabItem("↩️ Restore"):
                    with gr.Row():
                        qid_input = gr.Textbox(label="Quarantine ID")
                        restore_btn = gr.Button("Restore File")
                    restore_msg = gr.Textbox(label="Status")
                    restore_btn.click(restore_file_wrapper, inputs=qid_input, outputs=restore_msg)
        
        print("✓ Dashboard ready")
        return interface
    
    except ImportError:
        print("⚠️  Gradio not available - dashboard disabled")
        return None
 
dashboard = create_dashboard()
 
 
# CELL 17: FINAL DEMONSTRATION AND HELP
############################################################################
def print_help():
    """Print help menu"""
    help_text = """
╔══════════════════════════════════════════════════════════════════╗
║              PythonGuard Antivirus - User Guide                 ║
╚══════════════════════════════════════════════════════════════════╝
 
📚 AVAILABLE FUNCTIONS:
 
1. SCAN A SINGLE FILE:
   >>> result = antivirus.scan_file('/path/to/file')
   >>> print(result.detection, result.risk_level)
 
2. SCAN A DIRECTORY:
   >>> results = antivirus.scan_directory('/path/to/dir', recursive=True)
   >>> df = ScanReport.generate_dataframe(results)
   >>> print(df)
 
3. INTERACTIVE DIRECTORY SCANNER:
   >>> scan_directory_interactive()
 
4. UPLOAD FILE TO SCAN (Colab only):
   >>> scan_uploaded_file()
 
5. QUARANTINE A FILE:
   >>> quarantine_manager.quarantine_file(file_path, sha256, reason)
 
6. LIST QUARANTINED FILES:
   >>> quarantine_manager.list_quarantined()
 
7. RESTORE A FILE:
   >>> quarantine_manager.restore_file(quarantine_id)
 
8. VIEW DASHBOARD (Colab only):
   >>> dashboard.launch(share=False)
 
9. SETUP DIRECTORY MONITORING (Limited in Colab):
   >>> monitor_directory('/path', duration=60)
 
10. ADD CUSTOM SIGNATURE:
    >>> sig_db.add_signature('hash_here', 'Family.Type.Variant', 'HIGH')
 
11. GET SCAN STATISTICS:
    >>> stats = antivirus.get_statistics()
    >>> print(stats)
 
12. EXPORT RESULTS:
    >>> ScanReport.export_to_csv(results, 'output.csv')
 
13. VIEW LOGS:
    >>> with open('antivirus.log', 'r') as f:
    ...     print(f.read())
 
🎯 QUICK START:
   1. Run TEST 2 above to scan current directory
   2. Upload a file with scan_uploaded_file()
   3. Launch dashboard with dashboard.launch()
 
⚠️  IMPORTANT NOTES:
   • This is an EDUCATIONAL antivirus
   • Heuristic detection may produce false positives
   • In Colab, real-time monitoring is limited
   • Always verify detections before taking action
   • Keep signature database updated
 
📊 RISK SCORE SCALE:
   0-20:   SAFE
   21-40:  LOW RISK
   41-70:  MEDIUM RISK
   71-100: HIGH RISK
"""
    print(help_text)
 
# Print welcome message
print("\n" + "="*70)
print("✅ PythonGuard Antivirus Successfully Initialized")
print("="*70)
print(f"\n📊 Configuration:")
print(f"  • Signatures loaded: {sig_db.get_signature_count()}")
print(f"  • YARA available: {yara_scanner.available}")
print(f"  • Quarantine dir: {Config.QUARANTINE_DIR}")
print(f"  • Quarantined files: {quarantine_manager.get_quarantine_count()}")
print(f"  • Log file: {Config.LOG_FILE}")
 
print(f"\n💡 For help, run: print_help()")
print("="*70 + "\n")