# PE Packer Detector - Quick Start Guide

## 30-Second Overview

The PE Packer Detector identifies whether Windows executables (PE files) are packed or protected using commercial packers like UPX, VMProtect, Themida, etc.

**Key Features:**
- Detects 14+ known packers + generic packing patterns
- Multi-layered detection: section names, entry point signatures, entropy, imports
- Confidence scoring (0.0-1.0)
- Pure Python, no external dependencies
- 48 comprehensive tests (100% pass rate)

## Installation

```bash
# Already included in Innora-Sentinel
# No additional dependencies needed
```

## 5-Minute Quick Start

### Step 1: Import

```python
from src.analyzers_unified.binary.pe_packer_detector import PEPackerDetector
```

### Step 2: Prepare PE Information

```python
pe_info = {
    "sections": [
        {"name": "UPX1", "entropy": 7.9, "size": 32768, "flags": "rwx", "virtual_size": 65536},
        {"name": ".data", "entropy": 3.1, "size": 2048, "flags": "rw", "virtual_size": 4096},
    ],
    "entry_point_section": "UPX1",
    "entry_point_bytes": "60 BE 00 10 40 00 8D BE 00 F0 FF FF",
    "imports": {"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]},
    "overlay_size": 1024,
    "timestamp": 1609459200,
    "file_size": 65536,
    "dotnet": False,
    "machine": "I386",
}
```

### Step 3: Detect Packer

```python
detector = PEPackerDetector()
result = detector.detect(pe_info)

print(f"Packed: {result.is_packed}")
print(f"Confidence: {result.confidence:.2f}")
print(f"Detected Packer: {result.detections[0].packer_type.value if result.detections else 'None'}")
```

### Step 4: Interpret Results

```python
if result.is_packed:
    for detection in result.detections:
        print(f"\nPacker: {detection.packer_type.value}")
        print(f"Confidence: {detection.confidence:.2%}")

        for evidence in detection.evidence:
            print(f"  Evidence: {evidence.description}")
```

## Key Concepts

### Confidence Levels

| Level | Range | Meaning |
|-------|-------|---------|
| HIGH | 0.85+ | Definitely packed (reliable) |
| MEDIUM | 0.60-0.84 | Probably packed (investigate) |
| LOW | 0.30-0.59 | Possibly packed (weak indicator) |
| NONE | <0.30 | Not packed (no evidence) |

### Detection Methods

1. **Section Names** - Regex match against known packer sections
   - Example: `UPX1` → UPX packer

2. **Entry Point Signature** - Byte pattern at executable entry point
   - Example: `60 BE 00 10 40...` → UPX v3

3. **Entropy Analysis** - Shannon entropy of sections
   - Normal: 5.5-6.5 / Packed: >7.0 / Highly packed: >7.5

4. **Import Anomalies** - Suspicious import patterns
   - Example: Only kernel32.dll with LoadLibrary/GetProcAddress

5. **Section Permissions** - RWX (Read-Write-Execute) is suspicious
   - Normal code: RX / Normal data: RW / Packed: often RWX

6. **PE Overlay** - Extra data after file sections
   - File size > sum of sections

7. **Timestamp** - Suspicious/zero timestamps
   - 1970-01-01 (timestamp=0) is often spoofed

### PackerType Enum

```python
# Commercial packers
PackerType.UPX              # Ultimate Packer for eXecutables
PackerType.VMPROTECT        # VMProtect virtualization
PackerType.THEMIDA          # Themida/WinLicense
PackerType.ASPACK           # ASPack
PackerType.PECOMPACT        # PECompact
PackerType.MPRESS           # MPRESS

# .NET protectors
PackerType.CONFUSEREX       # ConfuserEx
PackerType.SMARTASSEMBLY    # SmartAssembly
PackerType.DOTFUSCATOR      # Dotfuscator

# Generic
PackerType.GENERIC_PACKER   # Unknown packer
PackerType.UNKNOWN_PACKER   # Unidentified
```

## Common Use Cases

### Use Case 1: Simple Binary Analysis

```python
detector = PEPackerDetector()
result = detector.detect(pe_info)

if result.is_packed:
    print(f"WARNING: Binary is packed ({result.detections[0].packer_type.value})")
else:
    print("Binary appears clean")
```

### Use Case 2: Detailed Analysis

```python
result = detector.detect(pe_info)

# Entropy analysis
print("Section Entropy Analysis:")
for entropy_info in result.entropy_info:
    status = "HIGH" if entropy_info.is_suspicious else "OK"
    print(f"  {entropy_info.section_name}: {entropy_info.entropy:.2f} [{status}]")

# Import analysis
if result.import_analysis:
    ia = result.import_analysis
    print(f"Imports: {ia.total_imports} from {ia.total_dlls} DLLs")
    if ia.only_kernel32:
        print("  WARNING: Only kernel32.dll imported")

# Permissions
if result.suspicious_permissions:
    print(f"WARNING: Suspicious permissions: {result.suspicious_permissions}")
```

### Use Case 3: Report Generation

```python
result = detector.detect(pe_info)
report = result.to_dict()

import json
print(json.dumps(report, indent=2, default=str))
```

## Input Data Format

Minimal required fields:
```python
{
    "sections": [{"name": str, "entropy": float}],  # Minimal
    "imports": {},
    "file_size": int,
}
```

Full format with all optional fields:
```python
{
    # Sections (required)
    "sections": [
        {
            "name": str,           # ".text", "UPX1", etc.
            "entropy": float,      # 0.0-8.0
            "size": int,           # Physical size
            "flags": str,          # "rx", "rw", "rwx"
            "virtual_size": int,   # Virtual size
        }
    ],

    # Entry point (optional but helpful)
    "entry_point_section": str,
    "entry_point_bytes": str,      # Hex format "60 BE 00 10"

    # Imports (optional but helpful)
    "imports": {
        "dll_name": ["api1", "api2"],
    },

    # File metadata
    "overlay_size": int,           # 0 if none
    "timestamp": int,              # Unix timestamp
    "file_size": int,              # Total size
    "dotnet": bool,                # False if native
    "machine": str,                # "I386", "AMD64"
}
```

## Troubleshooting

### Problem: False Positives (clean binary marked as packed)

**Causes:**
- High entropy legitimate code (compression, encryption)
- Minimal imports (small tools)
- RWX sections (rare but legitimate)

**Solutions:**
- Check confidence score - may be LOW
- Examine individual evidence items
- Run dynamic analysis for confirmation

### Problem: False Negatives (packed binary not detected)

**Causes:**
- Custom/modified packer
- Stripped signatures
- Unknown packer version

**Solutions:**
- Check entropy analysis (>7.0?)
- Check import analysis (minimal?)
- Look for other indicators
- May require manual unpacking

### Problem: Missing Detection Method

**Solution:**
- Check PE info is complete (sections, entry_point_bytes, imports)
- Verify hex format correct (e.g., "60 BE 00 10", not "60be0010")
- Ensure section names and permissions are accurate

## Performance Tips

1. **Cache detector instance:**
   ```python
   detector = PEPackerDetector()  # Create once
   for pe_file in pe_files:
       result = detector.detect(pe_file)
   ```

2. **Batch processing:**
   ```python
   detector = PEPackerDetector()
   results = [detector.detect(pe) for pe in pe_files]
   ```

3. **Minimal mode** (speed vs accuracy):
   - Use only section name matching (skip entropy/import analysis)
   - Create custom detector with subset of packers

## Integration Examples

### With PE Analysis Tool

```python
from src.analyzers_unified.binary.formats.pe_analyzer import PEAnalyzer
from src.analyzers_unified.binary.pe_packer_detector import PEPackerDetector

# Analyze PE
pe_analyzer = PEAnalyzer()
pe = pe_analyzer.analyze("malware.exe")

# Prepare info
pe_info = {
    "sections": [
        {"name": s.name, "entropy": s.entropy, "size": s.size,
         "flags": s.flags, "virtual_size": s.virtual_size}
        for s in pe.sections
    ],
    "entry_point_section": pe.entry_point_section,
    "entry_point_bytes": pe.entry_point_bytes.hex(),
    "imports": pe.imports,
    "overlay_size": pe.overlay_size,
    "timestamp": pe.timestamp,
    "file_size": pe.file_size,
    "dotnet": pe.is_dotnet,
    "machine": pe.machine_type,
}

# Detect packer
detector = PEPackerDetector()
packing_result = detector.detect(pe_info)

print(f"Packed: {packing_result.is_packed} (conf: {packing_result.confidence:.0%})")
```

## Testing

```bash
# Run all tests
pytest tests/unit/test_pe_packer_detector.py -v

# Run specific test
pytest tests/unit/test_pe_packer_detector.py::TestUPXDetection -v

# With coverage
pytest tests/unit/test_pe_packer_detector.py --cov --cov-report=html
```

## API Reference

### PEPackerDetector

```python
class PEPackerDetector:
    def detect(pe_info: Dict) -> PEPackerResult
    def _analyze_entropy(pe_info: Dict) -> List[EntropyInfo]
    def _analyze_imports(pe_info: Dict) -> ImportAnalysis
    def _check_suspicious_permissions(pe_info: Dict) -> List[str]
    def calculate_entropy(data: bytes) -> float
```

### Main Classes

```python
# Enums
PackerType              # Packer identification
PackerConfidence        # Confidence level

# Results
PEPackerResult          # Main output
PackerDetection         # Single detection
PackerEvidence          # Evidence item
EntropyInfo             # Entropy details
ImportAnalysis          # Import analysis
```

## Resources

- Full Documentation: `PE_PACKER_DETECTOR_README.md`
- Tests: `tests/unit/test_pe_packer_detector.py`
- Source: `src/analyzers_unified/binary/pe_packer_detector.py`

## Next Steps

1. Review `PE_PACKER_DETECTOR_README.md` for detailed documentation
2. Run test suite: `pytest tests/unit/test_pe_packer_detector.py -v`
3. Examine example files in `examples/` directory
4. Integrate into your analysis pipeline
5. Report issues or request features
