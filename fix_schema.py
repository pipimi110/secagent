"""Remove cvss_from_finding and replace with validate_cvss_vector."""
import re

path = r'D:\code\aiAgent_my_proj\AI4SEC\secagent\secagent\schema.py'
with open(path, encoding='utf-8') as f:
    content = f.read()

# Find cvss_from_finding function and everything until the next section header
pattern = r'def cvss_from_finding\(finding: dict\).*?(?=\n# ={10,})'
replacement = '''def validate_cvss_vector(vector: str) -> Tuple[bool, str]:
    """Validate CVSS 3.1 vector format. Returns (is_valid, error_message)."""
    if not vector.startswith("CVSS:3.1/"):
        return False, "Vector must start with CVSS:3.1/"
    
    required_metrics = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    valid_values = {
        "AV": {"N", "A", "L", "P"},
        "AC": {"L", "H"},
        "PR": {"N", "L", "H"},
        "UI": {"N", "R"},
        "S": {"U", "C"},
        "C": {"H", "L", "N"},
        "I": {"H", "L", "N"},
        "A": {"H", "L", "N"},
    }
    
    parts = vector.split("/")
    found_metrics = set()
    for part in parts[1:]:  # skip "CVSS:3.1"
        if ":" not in part:
            return False, f"Invalid segment: {part}"
        metric, value = part.split(":", 1)
        if metric not in required_metrics:
            return False, f"Unknown metric: {metric}"
        if value not in valid_values.get(metric, set()):
            return False, f"Invalid value for {metric}: {value} (expected one of {valid_values[metric]})"
        found_metrics.add(metric)
    
    missing = required_metrics - found_metrics
    if missing:
        return False, f"Missing metrics: {missing}"
    
    return True, ""


'''

new_content = re.sub(pattern, replacement, content, flags=re.DOTALL)

if new_content == content:
    print("ERROR: pattern not matched!")
else:
    with open(path, 'w', encoding='utf-8') as f:
        f.write(new_content)
    print(f"OK: replaced cvss_from_finding with validate_cvss_vector")
    # Verify
    with open(path, encoding='utf-8') as f:
        text = f.read()
    print(f"  cvss_from_finding present: {'cvss_from_finding' in text}")
    print(f"  validate_cvss_vector present: {'validate_cvss_vector' in text}")
    print(f"  Total lines: {len(text.splitlines())}")
