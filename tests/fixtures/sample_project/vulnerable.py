"""Deliberately vulnerable sample code — the fixture AgentSeeker fixes.

Every line marked VULN is one of the patterns a rule in AgentSeeker
detects. Do NOT use this file as an example of good code.
"""

import hashlib
import os
import pickle
import subprocess

import yaml

password = "hunter2"  # VULN FIX-010


def compute(expr):
    return eval(expr)  # VULN FIX-001


def run_command(cmd):
    os.system(cmd)  # VULN FIX-003


def list_files():
    return subprocess.run(["ls"], shell=True, capture_output=True)  # VULN FIX-004


def load_data(blob):
    return pickle.loads(blob)  # VULN FIX-005 (finding only)


def risky():
    try:
        return 1 / 0
    except:  # VULN FIX-006
        return None


def load_config(text):
    return yaml.load(text)  # VULN FIX-007


def fingerprint(data):
    return hashlib.md5(data).hexdigest()  # VULN FIX-008


def fetch(url):
    import requests

    return requests.get(url, verify=False)  # VULN FIX-009


def ask_age():
    age = int(input("Age: "))  # VULN FIX-011
    return age


def check_positive(n):
    assert n > 0, "n must be positive"  # VULN FIX-012
    return n


def run_dynamic(code):
    exec(code)  # VULN FIX-002 (finding only)


def greet():
    name = input("Name: ")  # VULN FIX-013 (finding only)
    return "Hello " + name
