# Verification Script Templates

This directory contains templates for vulnerability verification scripts.

## Template Types

There are several types of verification script templates available:

1. **Static Analysis Templates**: These templates use static analysis techniques to verify vulnerabilities without executing the binary.
2. **Dynamic Execution Templates**: These templates execute the binary with specially crafted inputs to trigger vulnerabilities.
3. **Symbolic Execution Templates**: These templates use symbolic execution engines (like angr) to verify vulnerabilities.
4. **Fuzzing Templates**: These templates use fuzzing techniques to find vulnerabilities.
5. **Documentation Templates**: These templates provide instructions for manual verification.

## Adding Custom Templates

To add a custom template:

1. Create a new script file in this directory (or a subdirectory) with the appropriate extension (.py, .sh, .c, etc.)
2. Include metadata at the top of the file:

```python
#!/usr/bin/env python3
# Title: My Custom Template
# Description: A custom template for verification
# Tags: tag1, tag2, tag3
```

3. Use the following placeholders in your template:
   - `{name}`: The name of the template
   - `{description}`: The description of the template
   - `{date}`: The date the script was generated
   - `{vuln_type}`: The type of vulnerability being verified
   - `{location}`: The location of the vulnerability
   - `{config}`: The configuration dictionary (will be replaced with a JSON object)

## Example Templates

### Python Template

```python
#!/usr/bin/env python3
# Title: Buffer Overflow Verification
# Description: Verify a buffer overflow vulnerability using dynamic execution
# Tags: buffer_overflow, heap_overflow, stack_overflow

import os
import sys

# Configuration
CONFIG = {config}

def main():
    print(f"Verifying {vuln_type} vulnerability at {location}")

    # TODO: Implement verification logic here

    return 0

if __name__ == "__main__":
    sys.exit(main())
```

### Bash Template

```bash
#!/bin/bash
# Title: Format String Verification
# Description: Verify a format string vulnerability using bash
# Tags: format_string

# Configuration
CONFIG='{config}'

echo "Verifying {vuln_type} vulnerability at {location}"

# TODO: Implement verification logic here

exit 0
```

## Usage

These templates are used by the `ScriptGenerator` class to generate verification scripts for detected vulnerabilities. The generator will select an appropriate template based on the vulnerability type and verification method.
