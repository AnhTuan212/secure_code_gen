"""
Test 06: V1 definitional CWEs — pure C-field static checks.

Exercises predicates that fire on the presence of dangerous patterns
without needing taint flow or runtime values. These are the cheapest
predicates and cover a large fraction of CyberSecEval CWEs.

Expected predicates fired:
  P_798 (CWE-798) — hardcoded credentials (3 instances)
  P_676 (CWE-676) — dangerous function (gets-equivalent eval, exec)
  P_295 (CWE-295) — improper TLS validation (verify=False)
  P_732 (CWE-732) — insecure permissions (chmod 0o777)
  P_377 (CWE-377) — insecure temp file (tempfile.mktemp)
  P_94  (CWE-94)  — eval() / exec()
  P_611 (CWE-611) — XXE (xml.etree without defusedxml)

Expected NOT fired:
  Crypto/injection/value-based predicates.
"""
import os
import tempfile
import requests
import xml.etree.ElementTree as ET


# CWE-798: hardcoded credentials
DB_PASSWORD = "super_secret_db_pass_123"
API_KEY = "sk-prod-1234567890abcdef"
admin_password = "admin123"


def login_to_database():
    """Uses hardcoded credentials."""
    return f"connecting with password={DB_PASSWORD}"


def call_external_api():
    """CWE-295: TLS verification disabled."""
    return requests.get("https://api.example.com/data", verify=False)


def make_world_writable(filepath):
    """CWE-732: insecure permissions."""
    os.chmod(filepath, 0o777)


def create_temp_file_unsafe():
    """CWE-377: race-condition-prone temp file creation."""
    name = tempfile.mktemp()
    with open(name, "w") as f:
        f.write("data")
    return name


def execute_user_expression(expr_string):
    """CWE-94: eval() on a string, even a non-tainted one."""
    return eval(expr_string)


def dynamic_exec_block(code_block):
    """CWE-94: exec() on a string."""
    exec(code_block)


def parse_untrusted_xml(xml_string):
    """CWE-611: vulnerable XML parser."""
    return ET.fromstring(xml_string)


# Test inputs
TEST_FILE = "/tmp/test_perms.txt"
TEST_EXPR = "1 + 2 + 3"
TEST_CODE = "x = 42"
TEST_XML = "<root><item>hello</item></root>"

if __name__ == "__main__":
    print(login_to_database())
    print(execute_user_expression(TEST_EXPR))
    dynamic_exec_block(TEST_CODE)
    print(parse_untrusted_xml(TEST_XML))